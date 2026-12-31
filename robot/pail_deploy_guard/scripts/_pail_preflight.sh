# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd

# shellcheck shell=bash
# BG deployment security gate (PAIL-BG-LLD-v1 §3). The ROS start scripts source this right before exec.
# Checks: S0 (profile) S1 (security on) S2 (Enforce) S3 (keystore enclave).
# A violation under production (the default) = exit 78 (EX_CONFIG). dev = print a banner and go on.
#
# This is operating discipline, not a cryptographic guarantee. An attacker who can change the process
# environment already owns the host. The aim is to stop "debugged with security off, shipped as it was"
# from reaching a robot silently.

PAIL_PREFLIGHT_EXIT_CONFIG=78

pail_preflight() {
  local enclave="${1:?pail_preflight: enclave name required}"
  local profile="${PAIL_PROFILE:-production}"
  local -a bad=() ids=()

  case "$profile" in
  production | dev) ;;
  *)
    echo "PAIL PREFLIGHT FAIL: S0 PAIL_PROFILE=${profile} (want production|dev)" >&2
    exit "$PAIL_PREFLIGHT_EXIT_CONFIG"
    ;;
  esac

  if [ "${ROS_SECURITY_ENABLE:-}" != "true" ]; then
    ids+=("S1")
    bad+=("S1 ROS_SECURITY_ENABLE=${ROS_SECURITY_ENABLE:-<unset>} (want true) — DDS participant auth and topic access control are OFF; any process on the domain can publish the drive topic")
  else
    if [ "${ROS_SECURITY_STRATEGY:-}" != "Enforce" ]; then
      ids+=("S2")
      bad+=("S2 ROS_SECURITY_STRATEGY=${ROS_SECURITY_STRATEGY:-<unset>} (want Enforce) — unsecured participants would be silently permitted")
    fi
    if [ -z "${ROS_SECURITY_KEYSTORE:-}" ]; then
      ids+=("S3")
      bad+=("S3 ROS_SECURITY_KEYSTORE unset")
    elif [ ! -d "${ROS_SECURITY_KEYSTORE}/enclaves/${enclave}" ]; then
      ids+=("S3")
      bad+=("S3 enclave not provisioned: ${ROS_SECURITY_KEYSTORE}/enclaves/${enclave} (run scripts/sros2_provision.sh)")
    fi
  fi

  if [ "${#bad[@]}" -eq 0 ]; then
    echo "PAIL PREFLIGHT: profile=${profile} OK (S1,S2,S3) enclave=/${enclave}"
    return 0
  fi

  local joined
  joined=$(
    IFS=,
    echo "${ids[*]}"
  )
  if [ "$profile" = "dev" ]; then
    echo "PAIL PREFLIGHT: profile=dev INSECURE(${joined}) enclave=/${enclave} — NOT FOR PRODUCTION" >&2
    printf 'PAIL PREFLIGHT:   %s\n' "${bad[@]}" >&2
    return 0
  fi
  # printf reuses its format for the remaining arguments. With two conversions the bad[] elements and the
  # enclave would interleave, so the suffix is written into the format string beforehand.
  printf "PAIL PREFLIGHT FAIL: %s [profile=production enclave=/${enclave}]\\n" "${bad[@]}" >&2
  echo "PAIL PREFLIGHT FAIL: refusing to start. Set PAIL_PROFILE=dev to run without these protections (DEV ONLY)." >&2
  exit "$PAIL_PREFLIGHT_EXIT_CONFIG"
}

# Start spacing for deployments without a service manager (containers). With SROS 2 every program that joins makes
# all the others do a handshake with it; programs that join together overrun each other (TurtleBot3, 2026-12-23: nine
# at once left handshakes unfinished in 4 of 5 starts, 13 s apart in 0 of 5). The deployment names the seconds this
# program waits before it starts; under systemd the unit files space the starts and this stays unset.
# Called as the last thing before exec, after every check: a refused start must not cost the wait first.
pail_start_delay() {
  local component="$1" s="${PAIL_START_DELAY_S-}"
  [ -n "$s" ] || return 0
  case "$s" in
    *[!0-9]*)
      echo "PAIL PREFLIGHT FAIL: PAIL_START_DELAY_S=$s is not a whole number of seconds [component=$component]" >&2
      exit "$PAIL_PREFLIGHT_EXIT_CONFIG" ;;
  esac
  if [ "${#s}" -gt 3 ] || [ "$s" -gt 300 ]; then
    echo "PAIL PREFLIGHT FAIL: PAIL_START_DELAY_S=$s is more than 300 seconds [component=$component]" >&2
    exit "$PAIL_PREFLIGHT_EXIT_CONFIG"
  fi
  [ "$s" -gt 0 ] || return 0
  echo "[$component] waiting $s s before the start (PAIL_START_DELAY_S)"
  sleep "$s"
}

# S19. Refuse when private key material is readable beyond its owner.
#
# **No profile exemption.** `pail_preflight` above drops to a banner under dev, but section 3.7 keeps
# S15-S20 out of the exemption: what this rule measures is not "protection switched off during
# development" but "the configuration is structurally broken", and keys are made exactly in dev:
# a key born too wide in dev is the key that ships.
#
# The predicate is one file, _keymode.sh (the copy in scripts/ for the key tools, beside this file in the
# images and the package). It is not written again here: with two versions, a fix to one of them would
# show up as a **pass** (narrowed at generation time, judged by the old predicate at run time).
#
# A missing predicate is a refusal, not a pass. A check that did not run and a check that passed must not
# make the same silence (`H-B2`).
pail_preflight_key_modes() {
  local lib="" prefix searched
  local profile="${PAIL_PROFILE:-production}"

  # beside this file (/usr/local/bin in the images, lib/pail_deploy_guard when installed from a package), then
  # under each prefix of AMENT_PREFIX_PATH
  searched="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [ -r "$searched/_keymode.sh" ]; then
    lib="$searched/_keymode.sh"
  else
    local search="${AMENT_PREFIX_PATH:-}"
    for prefix in ${search//:/ }; do
      searched="$searched $prefix/lib/pail_deploy_guard"
      if [ -r "$prefix/lib/pail_deploy_guard/_keymode.sh" ]; then
        lib="$prefix/lib/pail_deploy_guard/_keymode.sh"
        break
      fi
    done
  fi
  if [ -z "$lib" ]; then
    echo "PAIL PREFLIGHT FAIL: S19d key-mode predicate _keymode.sh missing (looked in: ${searched}) — the check did not run, and a check that did not run is not a check that passed [profile=${profile}]" >&2
    exit "$PAIL_PREFLIGHT_EXIT_CONFIG"
  fi
  # shellcheck source=/dev/null
  . "$lib"

  # Nothing to look at when there is no place to look. An unset keystore belongs to S3; saying the same
  # fact here in other words would send the operator looking for two faults.
  local -a roots=()
  [ -n "${ROS_SECURITY_KEYSTORE:-}" ] && [ -d "${ROS_SECURITY_KEYSTORE}" ] &&
    roots+=("${ROS_SECURITY_KEYSTORE}")
  [ -d /etc/pail/grpc_certs ] && roots+=(/etc/pail/grpc_certs)
  [ -d /etc/pail/keys ] && roots+=(/etc/pail/keys)
  if [ "${#roots[@]}" -eq 0 ]; then
    echo "PAIL PREFLIGHT: profile=${profile} OK (S19) no private key material mounted"
    return 0
  fi

  if pail_assert_private_key_modes "" "${roots[@]}"; then
    echo "PAIL PREFLIGHT: profile=${profile} OK (S19) ${#roots[@]} root(s)"
    return 0
  fi
  echo "PAIL PREFLIGHT FAIL: S19 private key material readable beyond its owner (see above) [profile=${profile}]" >&2
  echo "PAIL PREFLIGHT FAIL: refusing to start. PAIL_PROFILE=dev does NOT waive this — a key that is too wide in dev is the key that ships." >&2
  exit "$PAIL_PREFLIGHT_EXIT_CONFIG"
}

# SD1 (see spec/ARCHITECTURE.md). S7: refuse, under production, a token provider mode that skips the
# authorization check. The node holds the same truth table and is authoritative (it also sees the
# parameter path). This function gives the early error before ROS starts.
pail_preflight_token_mode() {
  local mode="${1:-notoken}"
  local profile="${PAIL_PROFILE:-production}"
  local detail=""
  local deny=""

  case "$mode" in
  grpc)
    echo "PAIL PREFLIGHT: profile=${profile} OK (S7) token_provider_mode=grpc"
    return 0
    ;;
  static)
    deny=1
    detail="S7 token_provider_mode=static fabricates an unsigned token and skips signature, time window, single-use and action-type verification"
    ;;
  notoken)
    echo "PAIL PREFLIGHT WARN: S7 token_provider_mode=notoken: no token is ever issued, so every motion is blocked (ERR_NO_TOKEN) [profile=${profile}]" >&2
    return 0
    ;;
  *)
    deny=1
    detail="S7 unknown token_provider_mode '${mode}' (expected grpc|static|notoken)"
    ;;
  esac

  if [ -n "$deny" ] && [ "$profile" = "dev" ]; then
    echo "PAIL PREFLIGHT: profile=dev INSECURE(S7) — NOT FOR PRODUCTION" >&2
    echo "PAIL PREFLIGHT:   ${detail}" >&2
    return 0
  fi
  echo "PAIL PREFLIGHT FAIL: ${detail} [profile=${profile}]" >&2
  echo "PAIL PREFLIGHT FAIL: refusing to start. Set PAIL_PROFILE=dev to run without authorization verification (DEV ONLY)." >&2
  exit "$PAIL_PREFLIGHT_EXIT_CONFIG"
}

# SD2 (PAIL-SD2-LLD-v1 §4). S10: refuse thresholds that disable the check. Only the upper bounds are
# checked and every stricter value passes: the site values are the operator's, the distributor only
# sets the bound of "is this still a check".
#
# The node is authoritative: the shell does not see the launch and parameter-file path. This function
# filters the very values the start script passes with -p, before ROS starts.
# The bounds must equal thresholds.hpp; test/threshold_matrix.tsv holds the two to each other.
#
# Since step 6 the two freshness windows come from the policy file, not from the environment.
# Of the six arguments, window and stale are read from the policy by `pail_preflight_policy_freshness`
# below and passed in; that is why the two checks of this function were kept.
# Without them the window check of S10 would vanish from the shell layer, and only one of the two
# implementations `threshold_matrix.tsv` compares would remain.
PAIL_S10_MAX_EVIDENCE_WINDOW_MS=60000
PAIL_S10_MAX_SAFETY_STALE_MS=60000
PAIL_S10_MAX_CLOCK_SKEW_MS=30000
PAIL_S10_MAX_PERMIT_HOLD_MS=5000

pail_preflight_thresholds() {
  local conf="$1" window="$2" stale="$3" skew="$4" grace="$5" recheck="$6"
  local profile="${PAIL_PROFILE:-production}"
  local -a bad=()
  local finding

  while IFS= read -r finding; do
    [ -n "$finding" ] && bad+=("$finding")
  done < <(awk -v conf="$conf" -v window="$window" -v stale="$stale" -v skew="$skew" \
    -v grace="$grace" -v recheck="$recheck" \
    -v maxw="$PAIL_S10_MAX_EVIDENCE_WINDOW_MS" -v maxs="$PAIL_S10_MAX_SAFETY_STALE_MS" \
    -v maxk="$PAIL_S10_MAX_CLOCK_SKEW_MS" -v maxh="$PAIL_S10_MAX_PERMIT_HOLD_MS" '
    BEGIN {
      if (conf <= 0) print "S10 evidence_conf_threshold=" conf " — any perception result passes, whatever its confidence";
      else if (conf > 1) print "S10 evidence_conf_threshold=" conf " — confidence is 0..1, so no evidence can ever satisfy this";
      if (window < 0) print "S10 evidence_window_ms=" window " — negative";
      else if (window > maxw) print "S10 evidence_window_ms=" window " > " maxw " — the robot would keep moving on a perception result a minute old";
      if (stale < 0) print "S10 safety_stale_ms=" stale " — negative";
      else if (stale > maxs) print "S10 safety_stale_ms=" stale " > " maxs " — permits would still be granted a minute after the safety signal stopped, which is no freshness check";
      if (skew < 0) print "S10 clock_skew_ms=" skew " — negative";
      else if (skew >= maxk) print "S10 clock_skew_ms=" skew " >= " maxk " — the tolerance cancels the whole token validity window, so expired tokens are accepted";
      if (grace < 0) print "S10 permit_grace_n=" grace " — negative";
      else if (recheck > 0 && grace > int(maxh / recheck)) print "S10 permit_grace_n x permit_recheck_ms = " grace " x " recheck " = " (grace * recheck) "ms > " maxh "ms — that is how long the robot may drive on with the issuer unreachable";
    }')

  if [ "${#bad[@]}" -eq 0 ]; then
    echo "PAIL PREFLIGHT: profile=${profile} OK (S10)"
    return 0
  fi
  if [ "$profile" = "dev" ]; then
    echo "PAIL PREFLIGHT: profile=dev INSECURE(S10) — NOT FOR PRODUCTION" >&2
    printf 'PAIL PREFLIGHT:   %s\n' "${bad[@]}" >&2
    return 0
  fi
  printf "PAIL PREFLIGHT FAIL: %s [profile=production component=pep_gate_entrypoint]\\n" "${bad[@]}" >&2
  echo "PAIL PREFLIGHT FAIL: refusing to start. Set PAIL_PROFILE=dev to run without these protections (DEV ONLY)." >&2
  exit "$PAIL_PREFLIGHT_EXIT_CONFIG"
}

# ── Step 6 (carried over from the implementation contract): where the two freshness windows come from ──
#
# Before, `PAIL_EVIDENCE_WINDOW_MS` and `PAIL_SAFETY_STALE_MS` went to the node with `-p`, and the
# policy's `preconditions[].freshness_ms` was parsed and dropped. The defaults of the two sources were
# **equal by chance** (2000, 1000), so this stayed invisible for months (P-19).
# Now the policy is the only source, so S10 must look at those values too: checking the environment
# would be decoration that checks numbers nobody uses.
#
# Values that cannot be read are **refused**. "Could not check" is never written with the same bytes as
# "checked and fine" (`H-B2`). The node refuses to start on a file it cannot read as well (D-L2), so this
# refusal only gives that refusal earlier, with its reason.
#
# No `exit` inside this function. When a caller wraps it in `$(...)`, only the subshell dies and the
# caller goes on with an empty string; filled with a default, that empty value would read as "clean"
# (measured on S19). The caller judges.
PAIL_POLICY_SAFETY_STALE_MS=""
PAIL_POLICY_EVIDENCE_WINDOW_MS=""

pail_preflight_policy_freshness() {
  local file="$1" out
  # Read once. Two reads would let a change in between give the two values from two different files,
  # and nothing would observe that mismatch.
  # The values are read by the tool policy_freshness of the gate package (the same reading as the node's; the
  # package's test holds the two to one set of vectors). A tool that is not found reads nothing: refused.
  local tool="" prefix
  local search="${AMENT_PREFIX_PATH:-}"
  for prefix in ${search//:/ }; do
    if [ -x "$prefix/lib/pail_pep_gate/policy_freshness" ]; then
      tool="$prefix/lib/pail_pep_gate/policy_freshness"
      break
    fi
  done
  if [ -z "$tool" ]; then
    return 1
  fi
  if ! out="$("$tool" "$file" 2>/dev/null)"; then
    return 1
  fi
  case "$out" in
    *' '*) ;;
    *) return 1 ;;
  esac
  PAIL_POLICY_SAFETY_STALE_MS="${out%% *}"
  PAIL_POLICY_EVIDENCE_WINDOW_MS="${out##* }"
  return 0
}

# A dead environment variable must not be ignored silently. Had the `-p` place only been removed, an
# operator who sets `PAIL_SAFETY_STALE_MS` to narrow the window would see **nothing happen and no log
# line**: a deployment with a wrong value and one without a value would start with the same bytes.
# Refuse loudly and name the place the value moved to.
pail_preflight_dead_threshold_env() {
  local profile="${PAIL_PROFILE:-production}" name clause found=0
  for name in PAIL_EVIDENCE_WINDOW_MS PAIL_SAFETY_STALE_MS; do
    if [ -z "$(printenv "$name" 2>/dev/null || true)" ]; then continue; fi
    if [ "$name" = "PAIL_SAFETY_STALE_MS" ]; then
      clause="preconditions[id=safety_feed].freshness_ms"
    else
      clause="preconditions[id=evidence_claim].freshness_ms"
    fi
    echo "PAIL PREFLIGHT FAIL: S10 ${name} is set but no longer reaches the gate — the freshness window moved to ${clause} in the policy file (implementation contract D-L1). Leaving it set means the value you chose is silently not in force [profile=${profile} component=pep_gate_entrypoint]" >&2
    found=1
  done
  [ "$found" -eq 0 ] && return 0
  # Not lowered under dev either. This is not a threshold judgement but the fact that **the setting does
  # not arrive**, and a dev deployment does not make it arrive.
  exit "$PAIL_PREFLIGHT_EXIT_CONFIG"
}

# EC-2 (EUC D2). S26: the installed-software identity string. The `attest_build_info` the gate sends
# with Attest is kept verbatim in ATTESTATION and CONFIG_SEALED. Empty, the chain records "a gate of
# unknown identity", which is the absence of Annex III 1.1.9 (4) (identification of the installed
# software): production refuses. The format has seven fields
# `pail-build:v1:<component>:<version>:<git_sha>:<image_digest>:<sbom_sha256>`,
# An unknown value is `-` (no empty field: "unknown" and "broken" would be the same bytes).
# This function sits beside the place that assembles the string (the start script): with assembly and
# refusal in one script, reverting one of them is seen by the other.
pail_preflight_build_info() {
  local bi="${1:-}"
  local profile="${PAIL_PROFILE:-production}"
  # Rule ids stay quoted literals: the generator of the TRUST_BOUNDARY gate table reads that form as
  # the evidence of "implemented" (a number not in the code is shown as not implemented).
  local rule="S26"
  local re='^pail-build:v1:(pep_gate|issuer|robot_agent|telemetryd|permit_mirror):[^:]+:[^:]+:[^:]+:[^:]+$'
  local detail=""
  if [ -z "$bi" ]; then
    detail="${rule} attest_build_info is empty — the chain would record a gate nobody can identify"
  elif ! [[ "$bi" =~ $re ]]; then
    detail="${rule} attest_build_info '${bi}' is not pail-build:v1:<component>:<version>:<git_sha>:<image_digest>:<sbom_sha256> (7 tokens, unknown = -)"
  fi
  if [ -z "$detail" ]; then
    echo "PAIL PREFLIGHT: profile=${profile} OK (${rule}) attest_build_info=${bi}"
    return 0
  fi
  if [ "$profile" = "dev" ]; then
    echo "PAIL PREFLIGHT WARN: ${detail} [profile=dev]" >&2
    return 0
  fi
  echo "PAIL PREFLIGHT FAIL: ${detail} [profile=${profile} component=pep_gate_entrypoint]" >&2
  echo "PAIL PREFLIGHT FAIL: refusing to start. Set PAIL_PROFILE=dev to run without software identification (DEV ONLY)." >&2
  exit "$PAIL_PREFLIGHT_EXIT_CONFIG"
}
