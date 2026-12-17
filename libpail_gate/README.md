# libpail_gate

The PAIL decision library: *is this command, right now, authorized by a token the issuer
signed, under the safety and evidence the policy demands?* One function (`gate_core`),
strict token verification (`strict_verify`, Ed25519 via libsodium), the sealed-policy
loader (`policy_load`), the keyring trust path (`keyring_bundle`), and the permit / step /
single-use / ESTOP state machine (`gate_session`) — behind one C ABI
(`include/pail_gate/pail_gate.h`, protobuf-binary buffers of `abi/pail_gate_abi.proto`).

It is **transport-neutral**: no ROS, no gRPC, no sockets. Everything that carries a command
to it and its verdict back is an *adapter* (`spec/ADAPTER_CONTRACT.md`):

| Adapter | Where | Needs ROS? |
|---|---|---|
| ROS 2 gate node (`pail_pep_gate`) | `robot/pail_pep_gate` — links the static decision core this directory installs as the package `pail_gate` | yes |
| Microduck (`pail-duckd`, Rust) | `adapters/microduck/`; links `libpail_gate.so` through the C ABI | **no** |

This directory is also the ROS 2 package `pail_gate` (`package.xml`, build type `cmake`): `colcon build` builds and
installs it like any CMake package, and the gate node finds it with `find_package(pail_gate)`. The source build of
the robot-side packages is described in `../docs/BUILD_FROM_SOURCE.md`.

## Build (no ROS)

```sh
cmake -S libpail_gate -B build -DBUILD_TESTING=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Dependencies: a C++17 compiler, CMake ≥ 3.16, protobuf (`libprotobuf-dev protobuf-compiler`),
libsodium (`libsodium-dev`), yaml-cpp (`libyaml-cpp-dev`). The token and plan messages come
from `../sdk/proto` (`pail.proto`, `token_service.proto`); point `-DPAIL_PROTO_ROOT=` elsewhere
if you vendor them. `Dockerfile.ci` builds and tests exactly this on Debian bookworm without
a ROS installation — that image is the proof that a non-ROS port needs nothing from the
ROS workspace.

Outputs: `libpail_gate.so` (SONAME 1), the headers, and the ABI `.proto` a binding
generator needs; for C++ consumers also two static decision cores with their CMake package
files (`pail_gate::pail_gate_core`, and `pail_gate::pail_gate_core_nopb`, the core as a gate built
without its token-service client links it: it refuses every token). The ABI major is `pail_gate_abi_version()`; an adapter refuses to run
against a different major.

## Batteries

The tests are registered by this directory's CMake and run in its build directory, whether it is
built alone or as the package `pail_gate` of a ROS 2 workspace (the gate node's package registers
only its own tests). Among them:
`gate_core`, `gate_failclosed`, `gate_defaults`, `world_match`, `time_strict`, `clock_drift`,
`contract_golden` (the frozen token vectors under `../spec/vectors`), `ra_boundary`,
`token_v5`, `session_snapshot`, `skills_load`, `key_revocation`, `keyring_bundle`, `gate_two_doors` (the C++ session and the C ABI side by
side, `G-ADP-03/04/05`).

## Naming

Two residues of where the code grew, both deliberate so the move is provably behaviour-free:

- `strict_verify.cpp` and `keyring_bundle.cpp` guard their libsodium/protobuf paths with
  `#if PAIL_ENABLE_GRPC == 1` (the ROS package's build option). This CMake defines it as 1
  for the shared library and the full static core — they always have both. Only the second
  static core (`pail_gate_core_nopb`) is compiled with 0, and without it the crypto paths compile
  to stubs answering `ERR_GRPC_DISABLED` (measured 2026-09-06: 5 of 11 batteries red).
- The C++ namespace is still `pail_pep_gate` — the library grew inside the ROS 2 gate package
and was moved out with its sources unchanged so that the move is
provably behaviour-free. Renaming the namespace is a separate, mechanical change.

## Step clocks (GC-TIME-1)

A positive `max_duration_sec` is a local elapsed-time budget, measured from the first
permitted command for the consumption key. It uses Linux `CLOCK_BOOTTIME` or macOS
`mach_continuous_time`, including suspend. Wall-clock corrections cannot reset, shorten
or extend that budget. Repeated commands and unreachable-issuer grace do not restart it.
An adapter tick services ordinary completion before rechecking the now-ended permit,
so normal completion does not emit a spurious constraint error.
At the elapsed deadline, command, grace and recheck paths refuse; the step timer consumes
and reports completion once. A timer delay does not authorize further commands.

Signed absolute token validity, evidence/safety freshness and clock-drift checks still use
the existing wall-clock contract. Both token validity and duration must hold; duration is
not permission to ignore expiry. A token with zero duration gives its step no deadline: the
step timer never completes it (below).

A step and the expiry of its token:

- A step with a positive duration whose token expires first (`now > not_after +
  clock_skew_ms`) is not completed. The step timer ends it and reports nothing, and a
  robot report for it (`CompleteStep`) is ignored. The issuer is not told to move on.
- The key of a step that ended this way is marked consumed in the session, as at a
  completion, so `consumed_size` also counts it. If the wall clock then steps back inside
  the allowance and the same token verifies again, the answer is `ERR_TOKEN_CONSUMED`: a
  step that ended is not permitted again and its budget is not restarted.
- The recheck that finds the held permit expired publishes `BLOCK ERR_EXPIRED` and asks
  for one report with detail `expiry:held_permit_recheck`, carrying the chain and token of
  the permit that was held. The step timer does not stop the permit, so this report is
  still made when the timer runs first. The decision asks for the report once. The ROS
  node hands every stop record (below) to a queue of its own (64 reports, off the
  executor thread) and resends it under the same report id and decision time until the
  robot agent acknowledges it; the agent answers a resend it has already queued as a
  duplicate. A report that stays unconfirmed is logged every 30th attempt, and one the
  agent refuses as malformed is given up and logged. The queue is not persisted, and the
  adapters built on the C ABI deliver the report in their own way.
- A step with zero duration has no deadline. The step timer never completes it; when its
  token expires it ends like any expired step, with nothing reported. A robot report
  (`CompleteStep`) still completes it while the token is valid. The issuer refuses to mint
  such a token (a plan step must carry a duration), so this is met only with an older
  issuer or a static provider.

The record of a stop — the decision that ends a held permit:

- The decision that stops the held permit asks for one report (`stop_record` in the
  session outcome). It is the recheck, or a command that arrives first: a command whose
  lookup has no token to offer (no token, error, revoked, or unanswered once the grace is
  refused), or one that meets a clock fault or a revoked held key. The report carries the
  chain and token of the permit that was held — not the ids of the lookup's answer, which
  is empty for a negative or unanswered lookup and names another plan after a supersession.
  A fatal decision latches the same ids. Whichever path decides first makes the record; the
  other then holds nothing and adds none.
- A command refused while the issuer still serves a token (a limit exceeded, evidence
  missing, a bad signature) is reported as before, under that token's ids; it is not a stop
  record. A command that arrives with the next plan's token is permitted under the new
  plan: nothing stops, and the end of the old plan is the issuer's own record
  (`CHAIN_SUPERSEDED`).
- `detail` says why, where the reason code alone does not: `stop:issuer_answered_no_token`,
  `stop:issuer_answered_error`, `stop:token_replaced` (all `ERR_NO_TOKEN`),
  `stop:issuer_answered_revoked` (`ERR_REVOKED` from a recheck, `ERR_NO_TOKEN` from a
  command), `stop:lookup_unanswered` (`ERR_ISSUER_UNREACHABLE`, or `ERR_NO_TOKEN` with no
  grace; a command that finds an expired permit during an outage also reads this way), and
  `expiry:held_permit_recheck` (`ERR_EXPIRED`). A step overrun (`ERR_CONSTRAINT`), a held
  key the bundle revoked (`ERR_REVOKED_KEY_ID`) and a clock fault (`ERR_CLOCK_DRIFT`, also
  when the step timer finds it) are reported with their existing detail.
- One stop is not reported: a chain this session latched fatal (the fatal report is the
  record). A held key the applied bundle no longer carries is reported (`ERR_UNKNOWN_KEY_ID`);
  the issuer treats that reason as a forgery and puts the reporting robot under a safe stop.
- With no permit held there is nothing to record: a refusal carries no held ids and no
  `stop:` marker (an expired bundle is still reported on every recheck, as before). The
  stop itself is unchanged by all of this: state, reason, the end of the permit and the
  refusal to forward are as before.
An unavailable or reversed elapsed clock blocks with `ERR_CLOCK_DRIFT` (latched per session).
An invalid/unrepresentable duration, or positive duration below 1 ms, is refused.

`GateInputs::step_deadline_ms` and `GateSession::step_deadline_ms()` are only a wall
projection for positive-duration diagnostics. The authoritative pair is `elapsed_now_ms`
and `step_deadline_elapsed_ms`. Refusal detail names `clock=elapsed` or `clock=wall`.
No monotonic timestamp is serialized or recovered across process/host restarts. The C ABI,
protobuf messages, token format and issuer executable are unchanged; C++ users must rebuild.

Tests: `step_clock` reproduces wall shifts using the session seam; Linux-only
`step_clock_injection` interposes clocks in its own process and exercises real signed tokens,
C++ session and C ABI. It does not change host time. `gate_two_doors` also runs with the real
OS clock. A fresh session has no active permit; this is not a new persistent replay store.

## A running gate and its keyring bundle

A gate does not need a restart to change the keys it trusts, and it does not keep trusting a
bundle past its expiry (SEC-H02):

- `GateSession::PollTrust()` — called from `pail_gate_tick` and, in the ROS 2 node, from a 250 ms
  timer — looks at the identity of the bundle file (inode, size, mtime) and reads it only when that
  changed. A higher `bundle_version` that passes the load checks (root signature, format, version
  floor, expiry, lifetime ceiling) replaces the keyring as a whole; the floor is written first. The
  same version is never applied, whatever its content. A candidate that fails a check changes
  nothing — in particular it does not extend the expiry of the bundle in use.
- Once the wall clock the gate reads passes `expires_at_unix` of the bundle in force, every decision
  is `BLOCK ERR_BUNDLE_EXPIRED`, on every path, also for a token that is itself still valid. The
  `now_ms` a caller hands in is not that clock.
- A permit held on a key the applied bundle no longer trusts ends at the next decision
  (`ERR_REVOKED_KEY_ID`, or `ERR_UNKNOWN_KEY_ID` when the key was dropped without being revoked).
- The environment selector `LoadTrustedKeyring` applies two rules in the production profile
  (`PAIL_PROFILE` other than `dev`): a missing state file is refused (`ERR_BUNDLE_STATE:missing`,
  nothing is created — initialise the floor once with `pail-keyring-sign init-floor`), and an
  undeclared `PAIL_KEYRING_MAX_LIFETIME_SEC` is refused (`ERR_BUNDLE_POLICY`).
- The bundle is read by shape: a member the format does not define, a member name given twice, an
  entry without a role, or a `key_id` twice in one list refuses the bundle. A token trust anchor is
  an entry whose role is exactly `issuer`.

Batteries: `trust_live` (both doors) and `trust_vectors` (the parity vectors the Go loader reads
too, `spec/vectors/keyring_bundle/vectors.json`).

## Signed-keyring remaining lifetime

The C++ loader checks `expires_at - now` at load against
`PAIL_KEYRING_MAX_LIFETIME_SEC`. Unset, the value is 86400 seconds in the `dev` profile and for a
caller of the path-taking `LoadKeyringBundle`; the production selector refuses an unset value. Explicit
malformed/nonpositive/out-of-range values fail with `ERR_BUNDLE_POLICY`, and
an excessive remaining window with `ERR_BUNDLE_LIFETIME`, before version state
is persisted. This is not bundle age. Root signature, rollback and expiry
checks remain independent. The ROS wrapper refuses startup for these policy
errors. The Go loader requires an explicit policy; do not infer identical
unset-variable behavior across languages. Rebuild C++ clients with this library.

### Local dual-signature requirement

Build with `-DPAIL_GATE_DUAL=ON` (OpenSSL 3.5+). For `LoadTrustedKeyring`
(including the ABI session), set `PAIL_DUAL_TRUST_FILE` to a trusted local
file before startup. Protect both the environment and the file from writes
by untrusted users. The file contains one ASCII record, at most 4096 bytes,
with an optional final LF:

```
policy:ed_generation:ml_generation:ed_id:ml_id:ml_spki_base64
```

Use positive decimal uint64 values, IDs of 1–64 characters from `[A-Za-z0-9._-]`,
and standard unwrapped Base64 of the ML-DSA-65 public key (DER SPKI).
The Ed25519 public key comes from the keyring. Never put private keys here.
Only an unset variable selects the legacy default. Empty paths, missing files
and malformed records return an empty keyring with `ERR_DUAL_CONFIG`.
An OFF build cannot honor a dual requirement and rejects both token formats.
Bundle updates retain the startup pins. Start a new session to change pins.
Low-level `LoadKeyringBundle` and `LoadKeyringJSON` do not read this variable.
