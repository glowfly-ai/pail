# Changes

## 0.2.8

Changes since 0.2.7. The token format and the wire messages to the Issuer are unchanged.

### Clock

- The gate can recover from a step of the robot's wall clock. Before 0.2.8 a wall clock that moved
  more than `clock_skew_ms` (500 ms) against the monotonic clock blocked every command with
  `ERR_CLOCK_DRIFT` until the gate was restarted. Now, after the clock has stayed within 50 ms of
  one value for 30 s, the gate takes it as the new reference and permits commands again. The token
  that was held before the clock moved is not permitted again; the next step needs a new token.
  The gate re-anchors at most 3 times in an hour; after that it does not re-anchor again until
  restart, and commands stay refused while the clock is off (the detail says why). A clock that
  keeps stepping (for example a VM agent that steps it every 20 s) is never quiet long enough to
  be re-anchored. A move of the wall clock back by more than 10 s is not re-anchored either and
  blocks until restart: a backward move is the one that makes an expired token look valid again.
  Within 10 s that risk remains for tokens that expired unused in the last seconds the clock went
  back (in `grpc` mode the Issuer still judges expiry by its own clock). A forward move is not
  bounded. A monotonic clock that goes backwards is never re-anchored. A re-anchor is
  announced once on `/pail/gate_state` (`BLOCK`, `ERR_CLOCK_DRIFT`, detail beginning
  `clock=reanchored`). The ROS 2 parameters `clock_reanchor_quiet_ms` (default 30000, 0 turns
  re-anchoring off as in 0.2.7), `clock_reanchor_band_ms` (default 50),
  `clock_reanchor_max_per_hour` (default 3) and `clock_reanchor_max_back_ms` (default 10000) set
  this.

### Step completion

- The ROS 2 gate accepts the robot's own report that a step is done, on the topic
  `/pail/step_complete` (`pail_msgs/StepComplete`: `stamp`, `skill`, `token_id`). For a skill whose
  `complete.signal` is `robot_report`, the report of the token that holds the step ends the step
  and sends the completion report to the Issuer once. For `robot_report+evidence` the step ends
  only when the evidence the skill names has arrived; without it the completion is refused
  (`ERR_NO_EVIDENCE`) and the step stays. A report without a token, for another token or skill, for
  a `duration` skill, for a step whose token names no skill (schema 4), after the token has expired,
  while the gate's clock is faulted, or for a chain latched fatal is ignored. The ROS 2 gate authorizes
  `/cmd_vel` as the skill `twist`, so a report ends a step there only when the skill registry's
  `twist` row says `robot_report`; the shipped `skills.diff_drive_amr.yaml` still ends every step by
  its duration. A completion refused for missing evidence is recorded as a stop (queued and resent
  like the other stop records). In 0.2.7 the ROS 2 gate ended every step by its duration. The SROS2
  policy allows the gate to subscribe to this topic.
- The robot's report through the C ABI (`pail_gate_complete_step`) is also not a completion while
  the gate's clock is faulted or the step's chain is latched fatal; the step is left to its timer.

### Images

- Two builds of the same sources on the same day give the same image ID. The package steps of the
  gate and Microduck images remove the install logs and the linker cache they wrote, and the build
  sets every file time and the image creation time to `SOURCE_DATE_EPOCH` (default: the start of
  the current UTC day).

### Permit lookup off the command path (ROS 2 gate, default)

- **Changed default.** A ROS 2 gate that has a token service now looks its permit up off the command
  path and reuses the signature check of an unchanged token. No setting is needed. To run as 0.2.7
  did, set `PAIL_TOKEN_FETCH_MODE=per_command` on the gate container (ROS parameter
  `token_fetch_mode:=per_command`).
- Three gate parameters:
  - `token_fetch_mode` — `auto` (default), `per_command` or `background`. `auto` is resolved once at
    start: `background` when a token service is configured (`token_provider_mode=grpc` or
    `use_token_service=true`), and `per_command` when none is. A stated value is not changed; `background` without a token service
    refuses to start, as does any other value.
    With `background`, a separate timer looks up the permit every `permit_recheck_ms` and at once
    when a step ends; a command judged while the kept answer is usable (at most
    `token_view_max_age_ms` old, OK, not a token this gate already consumed) does not wait for the
    lookup. A command finds no usable answer when no permit was looked up yet, after a refusal, or
    when the service stopped answering; it then looks up as before. The gate then runs its
    callbacks on two threads.
  - `token_verify_cache` — reuse the signature check of the permit while the same token bytes,
    signature and key id arrive under the same keyring. The validity window is checked on every
    command; a keyring that is applied voids every kept check. Unset, it follows the lookup mode:
    on with `background`, off with `per_command`.
  - `token_view_max_age_ms` — default and upper bound `permit_recheck_ms + PAIL_RPC_DEADLINE_MS`
    (150 ms with the defaults); values outside `[1, that bound]` refuse to start.
- The start-up line names both the mode in force and the value that was given:
  `PAIL_GATE_TOKEN_FETCH mode=background verify_cache=true max_age_ms=150 recheck_ms=100 requested=auto`.
- What changes against 0.2.7 with the default:

  | | 0.2.7, and `per_command` | 0.2.8 default |
  |---|---|---|
  | Lookup on the command path | one per command | none while the kept answer is usable |
  | A revocation (a person in the zone, an operator cancel, a revoked key) is noticed | at the next command or the 100 ms recheck, whichever is first | within `token_view_max_age_ms` (150 ms) |
  | Signature check | in full on every command | reused for the same token and keyring; the validity window on every command |
  | Gate executor threads | 1 | 2 |

  The stop the gate makes after a revocation is the same as before (state, reason, detail and stop
  record). The gate still judges every command against the token's bounds.
- Measured on 2026-12-08 (Jetson Orin Nano, SROS2 on, 20 Hz, CPU clocks pinned with
  `jetson_clocks`, measurement build of the gate, the two modes set explicitly as `per_command`
  and as `background` with reuse): the delay the gate and the bridge add to a command, p50 2.98 ms
  and 1.62 ms; a revocation reached the gate within 109 ms at most over 20 cancels in the second
  mode. These numbers are not comparable with the README's 2026-10-16 latency rows (another
  probe, clocks not pinned). On macOS with Docker and the mock base, the TurtleBot3 demo's 13
  scenes passed with each mode set explicitly.
- **Not measured.** The new default has not been run on a physical TurtleBot3. Every hardware
  record in `examples/tb3/HARDWARE.md` §8 (bundles up to 0.2.6) was measured with one lookup per
  command. On the hardware rig, `PAIL_HW_TOKEN_FETCH_MODE=per_command` gives that lookup mode.
- TurtleBot3 hardware rig: `start_demo_rig.sh` takes the optional `PAIL_HW_TOKEN_FETCH_MODE`
  (`auto`, `per_command` or `background`), passes it to the gate as `PAIL_TOKEN_FETCH_MODE` and
  records it for `restart-gate`. `up` and `restart-gate` refuse another value (exit 78).
- The gate library (`libpail_gate`) and the adapters built on its C ABI are unchanged; they keep
  their own lookup and do not reuse signature checks (the C ABI has no setting for it).
- Measurement builds only: the gate, the motion bridge and the robot agent carry per-command timing points
  for latency breakdowns (`PAIL_LATENCY_TRACE` for C++, build tag `pail_latency_trace` for Go). Shipped images
  are built without them; the points then compile to nothing.

### Evaluation bundle

- When the Docker image store names an image by another digest than the bundle's lock and no image
  archive is in the bundle's `images/` folder, the refusal (`IMAGE_MISSING`) names the archives
  the lock needs, the folder where they were looked for, and the two ways to supply them
  (`load --images-dir <folder>`, or putting them into that folder). Before, it told a bootstrap
  bundle's user to "load the supplied image archive", which that bundle does not carry.
- `load --images-dir` into a bundle folder that cannot be written stops before any image is loaded
  (`IMAGES_DIRECTORY_NOT_WRITABLE`, naming the folder and what to do), instead of failing at the
  copy step with a message about free space.

### Safe stops

- A token lookup checks the robot's safe stop again right before it serves a token or a delegation
  window, under the robot's lock that the stop also takes. Before, a stop that landed while a lookup
  was under way could still let that lookup hand out a window.
- A gateway that was not connected when a robot's stop was announced, or whose beacon stream fell
  behind, is told as the first message when it subscribes again that its robot is withheld (a safe
  stop, `LOCKDOWN`, an operator hold, or a required attestation missing). The Issuer ends a beacon
  stream that fell behind (`ABORTED`, so the gateway reconnects to the same Issuer) instead of
  dropping events on it silently. Before, the announcement was
  sent once, and a gateway that missed it kept its window until the window or its tokens ran out.
  A gateway cut off from the Issuer still keeps its window while it is offline, as before.
- The same forgery report (same robot and `report_id`) delivered again after an operator released
  the robot — a retry, or a resend after the robot agent restarted — no longer stops the robot
  again, also after an Issuer restart. The same holds, until the Issuer restarts, for reports that
  arrived while the robot was already stopped. A new report, or one without a `report_id`, still
  does.
- `OperatorService.ListSafeStops` lists the stops in force: the issuer-wide state and, per stopped
  robot, since when, the reason and the report id. `operator_cli -mode list-stops` prints it and
  needs no operator key. It is refused (`PERMISSION_DENIED`) to a caller the transport cannot
  identify and to a robot's certificate.

### Viam base adapter (gRPC interposer)

- A call that ends with `INTERNAL`, `UNKNOWN` or `DATA_LOSS`, or whose send failed after the
  command's bytes may have left, is followed by a `Stop`, as an unanswered call already was.
- A permitted command whose requester left while the gate judged it is not sent (`CANCELLED`).
  Before, it was sent and then stopped.
- At shutdown a second `Stop` follows the calls that were in flight.

### Key revocation

- A plan whose token the gate refused because the robot revoked the signing key
  (`ERR_REVOKED_KEY_ID`) is ended by the Issuer (`CHAIN_REVOKED`). Before, the plan stayed active,
  and when the robot trusted the key again it was served and the robot drove without a new
  command. A new plan is needed after the trust is restored.

### Wire contract vectors

- The frozen wire-schema vector (`spec/vectors/contract/proto_schema.vec`) now covers `robot_ops_service.proto`
  (`pail.robotops.v1`): 116 fields and 8 enum values. The `.proto` and the generated code are unchanged; the file
  was shipped before but a change to it was not checked against the vector.

### Plan status

- `GetPlanStatus` answers why the Issuer ended a plan while it ran: a `FAILED` plan carries the
  `Denial` of its cause (reason code, disposition, retry floor, and a detail naming what changed,
  for example `mutation=HUMAN_ENTER … HUMAN_IN_ZONE` for a person entering the robot's zone). The
  cause survives an Issuer restart. Before, the answer was only the step at which the plan ended.

### Upgrading from 0.2.7

- Nothing in a plan, a token or an adapter has to change.
- A ROS 2 gate that has a token service starts with the permit lookup off the command path. A robot
  compose file written for 0.2.7 works as it is; add `PAIL_TOKEN_FETCH_MODE=per_command` to the gate
  to keep the 0.2.7 lookup (on the TurtleBot3 hardware rig: `PAIL_HW_TOKEN_FETCH_MODE=per_command`).
- The gate now takes a new clock reference by itself after a wall-clock step; the ROS parameter
  `clock_reanchor_quiet_ms:=0` keeps the 0.2.7 behaviour (blocked until the gate is restarted).
- Build ROS 2 nodes that use `pail_msgs` against this release's messages (`StepComplete` is new);
  do not mix them with nodes built against 0.2.7's.
- An SROS2 keystore generated for 0.2.7 does not let the gate subscribe to `/pail/step_complete`;
  regenerate it from this release's policy when a skill ends its step by the robot's report.
