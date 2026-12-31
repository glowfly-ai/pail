#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd

set -euo pipefail

# The folder of this script: /usr/local/bin in the images, lib/pail_pep_gate of the ROS prefix when installed
# from a package. The node and the start-up check are looked up here first, then under each prefix of
# AMENT_PREFIX_PATH.
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Map env vars -> ROS2 params for pep_gate_node.
# Defaults are aligned with compose env.

TOKEN_MODE="${PAIL_TOKEN_PROVIDER_MODE:-notoken}"
STATIC_TARGET="${PAIL_STATIC_TARGET_OBJECT_ID:-}"
ROBOT_ID="${PAIL_ROBOT_ID:-robot-1}"
EVID_CONF="${PAIL_EVIDENCE_CONF_THRESHOLD:-0.90}"
# Must equal the node's default of `policy_file`. This script passes it, so in practice this value is the
# authoritative one; the node's literal covers starts that do not go through this script.
POLICY_FILE="${PAIL_POLICY_FILE:-/etc/pail/policy.yaml}"
TOKEN_SERVICE_ADDR="${PAIL_TOKEN_SERVICE_ADDR:-127.0.0.1:50051}"
PERMIT_RATE_HZ="${PAIL_PERMIT_RATE_HZ:-20}"
PERMIT_RECHECK_MS="${PAIL_PERMIT_RECHECK_MS:-100}"
PERMIT_DEADLINE_MS="${PAIL_PERMIT_DEADLINE_MS:-100}"
CLOCK_SKEW_MS="${PAIL_CLOCK_SKEW_MS:-500}"
# AV1 (AV LLD §1.2): consecutive unanswered rechecks tolerated before the
# permit heartbeat stops. 0 = pre-AV1 behaviour (stop on the first failure).
PERMIT_GRACE_N="${PAIL_PERMIT_GRACE_N:-3}"

# D4 skew seam hygiene: compose always defines the seam vars, but libfaketime
# treats an *empty* FAKETIME as "set" and then ignores FAKETIME_TIMESTAMP_FILE
# (measured, 0.9.12) — file-controlled rewinds silently never fire. An inert
# seam must be absent, not empty.
for _v in LD_PRELOAD FAKETIME FAKETIME_TIMESTAMP_FILE; do
  if [ -z "$(printenv ${_v} 2>/dev/null || true)" ]; then unset ${_v} 2>/dev/null || true; fi
done

# ROS 2 setup scripts may reference optional env vars that are unset.
# With `set -u`, that can cause "unbound variable" errors (observed on AMENT_TRACE_SETUP_FILES).
set +u
# A missing distribution is a configuration error: refuse with 78 (no restart under systemd), not a shell error.
if [ -z "${ROS_DISTRO:-}" ]; then
  echo "PAIL PREFLIGHT FAIL: ROS_DISTRO is not set: the ROS environment cannot be loaded [profile=${PAIL_PROFILE:-production} component=pep_gate_entrypoint]" >&2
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

echo "[pep_gate_entrypoint] AMENT_PREFIX_PATH=${AMENT_PREFIX_PATH:-}" || true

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

# Build ros2 args; avoid invalid "-p name:=" when value is empty.
# --disable-external-lib-logs: log to the console only (the journal under systemd). The service may write nowhere but
# its keyring folder, and ROS's file logger would abort the node trying to create $HOME/.ros/log.
ROS_ARGS=(
  --ros-args
  --disable-external-lib-logs
  -p robot_id:=${ROBOT_ID}
  -p token_provider_mode:=${TOKEN_MODE}
  -p policy_file:=${POLICY_FILE}
  -p evidence_conf_threshold:=${EVID_CONF}
  -p token_service_addr:=${TOKEN_SERVICE_ADDR}
  -p permit_rate_hz:=${PERMIT_RATE_HZ}
  -p permit_recheck_ms:=${PERMIT_RECHECK_MS}
  -p permit_deadline_ms:=${PERMIT_DEADLINE_MS}
  # `evidence_window_ms` and `safety_stale_ms` are no longer ROS parameters
  # (step 6, implementation contract). The node reads the values from the policy's
  # `preconditions[].freshness_ms` itself. Left here, ROS would **silently ignore** the undeclared
  # parameters, and that silence would log the same as "the setting was applied".
  -p clock_skew_ms:=${CLOCK_SKEW_MS}
  -p permit_grace_n:=${PERMIT_GRACE_N}
)

# 0.2.8 (G61, GDA): where the permit lookup happens and whether a signature check is reused. Unset = the node's
# defaults: token_fetch_mode=auto (background when a token service is configured, else per_command), the reuse
# following that mode, and the kept-answer age bound = permit_recheck_ms + PAIL_RPC_DEADLINE_MS.
# PAIL_TOKEN_FETCH_MODE=per_command gives the 0.2.7 behaviour.
if [ -n "${PAIL_TOKEN_FETCH_MODE:-}" ]; then
  ROS_ARGS+=( -p token_fetch_mode:="${PAIL_TOKEN_FETCH_MODE}" )
fi
if [ -n "${PAIL_TOKEN_VERIFY_CACHE:-}" ]; then
  ROS_ARGS+=( -p token_verify_cache:=${PAIL_TOKEN_VERIFY_CACHE} )
fi
if [ -n "${PAIL_TOKEN_VIEW_MAX_AGE_MS:-}" ]; then
  ROS_ARGS+=( -p token_view_max_age_ms:=${PAIL_TOKEN_VIEW_MAX_AGE_MS} )
fi

# Optional robot-class registry selection. Empty preserves existing deployments.
if [ -n "${PAIL_ROBOT_CLASS:-}" ]; then
  ROS_ARGS+=( -p robot_class:="${PAIL_ROBOT_CLASS}" )
fi

if [ -n "${STATIC_TARGET}" ]; then
  # Force string type (otherwise numeric-looking ids may be parsed as integers)
  # Use YAML single-quoted string.
  ROS_ARGS+=( -p static_target_object_id:="'${STATIC_TARGET}'" )
fi

# SD5 / C-B3 (implementation contract, §5): the live tier brings the gate up with
# use_sim_time set — simulation is legitimate, and the config seal records it.
# Unset means "do not pass the parameter" (rclcpp's implicit default), not
# "pass false".
if [ -n "${PAIL_USE_SIM_TIME:-}" ]; then
  ROS_ARGS+=( -p use_sim_time:=${PAIL_USE_SIM_TIME} )
fi

# BG (PAIL-BG-LLD-v1 §3): refuse to start with DDS protections off unless
# PAIL_PROFILE=dev says so explicitly.
pail_find_searched=""
if ! preflight="$(pail_find pail_deploy_guard _pail_preflight.sh)"; then
  pail_find pail_deploy_guard _pail_preflight.sh >/dev/null || true
  echo "PAIL PREFLIGHT FAIL: the start-up check _pail_preflight.sh was not found (looked in: ${pail_find_searched}) — no check ran, and a check that did not run is not a check that passed [profile=${PAIL_PROFILE:-production} component=pep_gate_entrypoint]" >&2
  exit 78
fi
# shellcheck source=/dev/null
. "$preflight"
pail_preflight pep_gate
# S19: private key modes. Beside `pail_preflight`, not inside it:
# that one drops to a banner under dev, and S15-S20 are not exempt.
pail_preflight_key_modes
# SD1 (PAIL-SD1-LLD-v1 §2.2): S7 token provider mode. The node re-checks this.
pail_preflight_token_mode "${TOKEN_MODE}"
# Step 6: an environment variable left where the windows used to be would be ignored silently.
# Called **before** S10: a setting that does not arrive is a problem ahead of the threshold check,
# and placed after it, it would be buried under the S10 banner of a dev deployment.
pail_preflight_dead_threshold_env

# SD2 (PAIL-SD2-LLD-v1 §4.2): S10 on the values this script is about to pass.
# The node re-checks them, and also sees the launch/parameter-file path.
#
# Only the two freshness windows come from elsewhere: the policy file, not the environment (step 6).
# Unreadable, the start stops here: the node refuses the same file (D-L2), so no deployment is lost,
# and the log gains what S10 could not see.
if ! pail_preflight_policy_freshness "${POLICY_FILE}"; then
  echo "PAIL PREFLIGHT FAIL: S10 could not read preconditions[safety_feed].freshness_ms and preconditions[evidence_claim].freshness_ms from ${POLICY_FILE} — the two freshness windows were not checked, and a check that did not run is not a check that passed [profile=${PAIL_PROFILE:-production} component=pep_gate_entrypoint]" >&2
  exit "$PAIL_PREFLIGHT_EXIT_CONFIG"
fi
pail_preflight_thresholds "${EVID_CONF}" "${PAIL_POLICY_EVIDENCE_WINDOW_MS}" \
  "${PAIL_POLICY_SAFETY_STALE_MS}" \
  "${CLOCK_SKEW_MS}" "${PERMIT_GRACE_N}" "${PERMIT_RECHECK_MS}"

# EC-2 (EUC D2): assemble the installed-software identity string the gate sends with Attest.
# Version and git are written by the image build to /usr/share/pail/build_info.env (beside the SBOM:
# /etc/pail is where every compose profile bind-mounts the config tree, so a file placed there was
# hidden in deployments: a plain `docker run` showed version and git while compose
# showed `-:-`, measured 2026-09-06); the SBOM hash is measured here, now
# (a changed file changes the string: that is the point of the field). The image digest cannot be known
# by the image itself, so the deployment gives it as PAIL_IMAGE_DIGEST (`-` when absent).
# A deployment may replace the whole string with PAIL_ATTEST_BUILD_INFO; S26 still checks its
# format.
PAIL_BUILD_VERSION="-"; PAIL_BUILD_GIT_SHA="-"
_build_info_file="${PAIL_BUILD_INFO_FILE:-/usr/share/pail/build_info.env}"
if [ -f "${_build_info_file}" ]; then
  # shellcheck source=/dev/null
  . "${_build_info_file}"
fi
_sbom_file="${PAIL_SBOM_FILE:-/usr/share/pail/sbom/pep_gate.cdx.json}"
_sbom_sha="-"
if [ -f "${_sbom_file}" ]; then
  _sbom_sha="$(sha256sum "${_sbom_file}" | cut -c1-64)"
fi
_digest="${PAIL_IMAGE_DIGEST:--}"
ATTEST_BUILD_INFO="${PAIL_ATTEST_BUILD_INFO:-pail-build:v1:pep_gate:${PAIL_BUILD_VERSION:--}:${PAIL_BUILD_GIT_SHA:--}:${_digest//:/%3A}:${_sbom_sha}}"
pail_preflight_build_info "${ATTEST_BUILD_INFO}"
ROS_ARGS+=( -p attest_build_info:="${ATTEST_BUILD_INFO}" )

# SROS2 (M7, LLD-v2 §3): run inside the pep_gate enclave when security is on.
if [ "${ROS_SECURITY_ENABLE:-false}" = "true" ]; then
  ROS_ARGS+=( --enclave /pep_gate )
  echo "[pep_gate_entrypoint] SROS2 enabled: enclave=/pep_gate strategy=${ROS_SECURITY_STRATEGY:-} keystore=${ROS_SECURITY_KEYSTORE:-}"
fi

if ! node="$(pail_find pail_pep_gate pep_gate_node)"; then
  pail_find pail_pep_gate pep_gate_node >/dev/null || true
  echo "PAIL PREFLIGHT FAIL: pep_gate_node was not found (looked in: ${pail_find_searched}) [profile=${PAIL_PROFILE:-production} component=pep_gate_entrypoint]" >&2
  exit "$PAIL_PREFLIGHT_EXIT_CONFIG"
fi
pail_start_delay pep_gate
exec "$node" "${ROS_ARGS[@]}"
