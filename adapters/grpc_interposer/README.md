# PAIL gRPC interposer (Viam base API)

Experimental. Measured against Viam's `fake` base component only; it has not been validated on a physical robot.

`interposer` is a gRPC server that stands between a requester and a robot that serves Viam's base API
(`viam.component.base.v1`, `viam.robot.v1`). Every call the requester makes is looked up in a treatment table.
A motion command is measured and handed to the PAIL gate library (`libpail_gate`, over its C ABI); it reaches the
robot only when the gate permits it, and its bytes are forwarded unchanged. The interposer does not judge: every
verdict is the library's, as in the ROS 2 gate and the Microduck adapter. It does not replace the robot's own
control loop or any protective function of the robot.

The adapter is optional. The Core, the ROS 2 reference and the evaluation bundle do not build or run it, and no
image or executable of it is part of an evaluation bundle: you build it from this source.

[한국어 안내](README.ko.md)

## What happens to each call

The treatment table is data: [`interposer.yaml`](interposer.yaml). One row per gRPC method.

| Method | Treatment | What the interposer does |
|---|---|---|
| `/viam.component.base.v1.BaseService/SetVelocity` | judge | Measures forward speed (`linear.y`) and turn rate (`angular.z`), asks the gate, forwards on PERMIT. Any other axis set is refused. |
| `/viam.component.base.v1.BaseService/MoveStraight` | judge | Measures the speed (`mm_per_sec`), asks the gate, forwards on PERMIT; the response is the robot's completion report. `distance_mm` is carried, not measured. |
| `/viam.component.base.v1.BaseService/Spin` | judge | Measures the turn rate (`degs_per_sec`), asks the gate, forwards on PERMIT; the response is the robot's completion report. `angle_deg` is carried, not measured. |
| `/viam.component.base.v1.BaseService/SetPower` | deny | Refused: a power fraction cannot be measured in the units the limits use. |
| `/viam.component.base.v1.BaseService/DoCommand` | deny | Refused: an arbitrary command channel. |
| `/viam.component.base.v1.BaseService/Stop` | pass | Forwarded as it is. A stop is never refused. |
| `/viam.component.base.v1.BaseService/IsMoving` | pass | Forwarded as it is (read-only). |
| `/viam.component.base.v1.BaseService/GetProperties` | pass | Forwarded as it is (read-only). |
| `/viam.component.base.v1.BaseService/GetGeometries` | pass | Forwarded as it is (read-only). |
| `/viam.robot.v1.RobotService/StartSession` | session | Answered by the interposer and never forwarded. |
| `/viam.robot.v1.RobotService/SendSessionHeartbeat` | session | Answered by the interposer and never forwarded. |
| `/viam.robot.v1.RobotService/ResourceNames` | pass | Forwarded as it is (read-only). |
| `/viam.robot.v1.RobotService/GetMachineStatus` | pass | Forwarded as it is (read-only). |
| `/viam.robot.v1.RobotService/GetVersion` | pass | Forwarded as it is (read-only). |
| `/viam.robot.v1.RobotService/StopAll` | pass | Forwarded as it is. A stop is never refused. |

A method that is not in the treatment table is refused with `PERMISSION_DENIED`. That includes every other Viam
component and service: this edition covers the wheeled base only.

A judged request is forwarded byte for byte, so everything in it has to be accounted for. A request that sets
anything the table row does not name is refused as unmeasurable, not judged as zero: another velocity axis
(`linear.x`, for example), a populated `extra`, a field this build does not know, or a component other than the
base given with `--base`. Speeds are measured as absolute values. `distance_mm` and `angle_deg` are forwarded but
not measured: no limit bounds them; the step's duration and the measured speed do.

**The robot session.** When the gate grants a permit, the interposer opens one session with the robot and
heartbeats it (every third of the robot's heartbeat window, at most every 250 ms). A judged command is forwarded
only under the permit it was decided under and with that session:

- If no robot session could be opened, the command is refused (`UNAVAILABLE`, "no robot session is held"). If the
  robot link is not connected, or does not take the command, within 300 ms, the command is refused ("the robot
  link is not connected", "the robot link did not take the command") instead of waiting on the link. A command
  refused for the link before the gate was asked was not judged and is not in the ledger. The refusals "the
  robot link did not take the command" and "the permit ended before the command was sent" come after the gate
  permitted the command: that decision is in the ledger and the command was not delivered.
- If the permit ended between the decision and the send, the command is refused ("the permit ended before the
  command was sent").
- When a permit ends — by its deadline, by expiry or revocation, or because the issuer stopped answering — the
  interposer forgets the session and sends `Stop` to the configured base. A robot may take a command into effect
  after a `Stop` that was sent later, so when the robot answers a forwarded call after its permit ended, the
  interposer sends `Stop` once more (under whatever session it holds then). Such a late answer completes no step.
- A forwarded call does not end when the requester's call ends. If the requester cancels, or its deadline
  passes, while the call is at the robot, the interposer sends `Stop` (nobody is waiting for that motion), keeps
  waiting for the robot's answer for up to 60 s, and sends `Stop` again when it comes. To end a motion early,
  call `Stop`; do not rely on cancelling the call.
- A judged call that the robot has not answered within 60 s is cancelled and the base is stopped, also while the
  requester is still waiting; the same when a call ends with `UNAVAILABLE`, `DEADLINE_EXCEEDED`, `CANCELLED`,
  `INTERNAL`, `UNKNOWN` or `DATA_LOSS` (the interposer takes these for a call the robot did not answer, also when
  the robot itself answered so; a link that broke under the call gives some of them), and when sending the
  command failed after its bytes may have left. A motion that takes longer than 60 s needs several commands.
- A permitted command whose requester left while the gate was judging it is not sent (`CANCELLED`).
- A `Stop` the interposer sends — at a permit's end, after a late answer, after an abandoned or unanswered call —
  can stop a command that was permitted just before it, the first command of the next step for example. Then
  the requester has to send it again.
- If the gate cannot be ticked or cannot take a token, or a heartbeat fails, the interposer sends `Stop` and
  refuses judged commands until the gate works again and a permitted command has a robot session again. The
  same permit resumes; no new plan is needed for that.
- On SIGTERM or SIGINT it sends `Stop`, gives the calls in flight up to 3 s, and sends `Stop` once more before it
  exits (a command in flight may have taken effect after the first one). A crash or `SIGKILL` sends nothing: then only the
  robot's own session timeout stops the base.

A requester's own session calls are answered locally, so a requester cannot hold the robot's session. The
requester's metadata is not forwarded to the robot — no `authorization` header and no header of its own; the
robot is told only which PAIL session a call belongs to.

## Limits of this edition

Read these before you connect anything that moves.

- **All three connections are plaintext.** The requester-facing port, the connection to the robot and the
  connection to the PAIL agent use no TLS and no client authentication. Whoever can reach those networks can read
  and alter requester commands, tokens and the agent's answers, and can call the robot directly. Use the
  interposer on an isolated network only. At start-up it logs one line per plaintext connection with its address
  (`PAIL PREFLIGHT WARN:` under a production profile, `PAIL PREFLIGHT NOTE:` otherwise). TLS is not implemented in
  this edition.
- **The robot is called without authentication.** The interposer's own calls to the robot (session, heartbeat,
  `Stop`, forwarded commands) carry no credentials, and it has no option for any. The robot must accept them, so
  the robot network has to be isolated as well: together with the plaintext limit this means that any other
  device on the robot network can command the robot directly, around PAIL. Robot credentials are not implemented
  in this edition.
- **The default listen address is `127.0.0.1:9090`.** To serve another host you pass `--listen` yourself, and the
  plaintext limit above then applies to that network.
- **The safety feed is the robot link, nothing more.** The gate's safety input in this adapter has one source,
  `VIAM_LINK`: an answered heartbeat (or, without a session, an answered read-only call) is reported as level
  `OK`. `OK` here means that the robot link answers, not that the robot is safe. The robot's own fault or
  emergency-stop state is not read. A link that stops answering makes the feed go stale, and no new permit is
  granted.
- **There is no observe mode.** Under a policy with `gate_mode: observe` the interposer refuses to start (exit
  code 78). The adapter contract's observe behaviour (forward, and record what would have been blocked) is not
  implemented in this edition.
- **Measured against the `fake` base only.** The conformance rig drives viam-server's `fake` base model. No
  physical robot, no real motor controller and no real network fault has been measured. Stopping distance and
  stopping time on a real base are not claimed.
- **Wheeled base only.** Arms, grippers, motion planning and every other Viam API are refused because they are not
  in the table.
- **The gate is ticked on a period, not before each command.** The interposer calls `pail_gate_tick` every
  `--recheck` (100 ms by default). [The adapter contract](../../spec/ADAPTER_CONTRACT.md), section 2, describes how
  a command is answered when it arrives after a step's duration has elapsed and before the next tick.
- **A slow robot link ends sessions.** A heartbeat that is not answered within half the heartbeat window (and
  never less than the heartbeat period) counts as a lost session: `Stop`, and judged commands are refused until a
  new session is open. Over a link whose round trip is close to that, every session is dropped this way and the base is stopped each time.
  The gate's permit is not ended by that; the same permit goes on with the next session.
- **Attestation needs a readable executable.** The interposer measures its own executable file and sends that
  measurement to the agent as its attestation, with the `--build-info` string. The issuer treats it as a known
  component only if that measurement is registered with it; otherwise the call is answered and the measurement
  is recorded as unknown. The default string names the component and claims no version; pass your build's. Under a production profile the interposer refuses to start when it cannot read its executable.
- **After a panic in a handler** the interposer sends `Stop` and refuses judged commands until it is restarted.
- **A requester's local session** is answered with a fixed heartbeat window of 2 s, whatever the robot's is.
- **A binary built without cgo cannot run.** See "Build and test".

## viam-server is not part of this distribution

The interposer speaks the public Viam API through the Go module `go.viam.com/api` (Apache-2.0). viam-server, the
robot server, is licensed under AGPL-3.0. It is not included in this repository or in any PAIL bundle, and it is
not linked into any PAIL binary. The conformance rig builds its fake robot image on your machine: the build
downloads a pinned viam-server release from Viam's distribution address, checks its SHA-256, and the rig runs it as
a separate process in its own container. If you redistribute such an image, the terms of AGPL-3.0 apply to it.

## Build and test

The decision library is C++ behind a C ABI, so an enforcing interposer is a cgo build.

Unit tests without a C toolchain (this is what the public CI runs):

```sh
cd adapters/grpc_interposer
CGO_ENABLED=0 GOFLAGS=-mod=readonly go vet ./... && CGO_ENABLED=0 GOFLAGS=-mod=readonly go test -count=1 ./...
```

A binary built this way contains no gate library. It refuses to start with
`PAIL PREFLIGHT FAIL: libpail_gate: libpail_gate is not linked: …` and exit code 78, before it opens any port.

The enforcing build, from the repository root (Docker):

```sh
docker build -f examples/viam/Dockerfile -t pail/viam-interposer:local .
```

That recipe builds `libpail_gate` from this tree, runs the Go tests with cgo on against the real library, and
keeps `interposer` and the rig programs. To build outside Docker, install the library, then set
`CGO_LDFLAGS=-L<its lib directory>` for the build and `LD_LIBRARY_PATH` for the run.

Start-up needs a policy file, a keyring, the treatment table and the skill registry of the robot class
([`config/skills.viam_base.yaml`](../../config/skills.viam_base.yaml)); `interposer --help` lists the flags. A
production profile (`PAIL_PROFILE` other than `dev`) refuses to start when the table and the registry disagree or
when there is no trust anchor.

## Conformance rig

[`pvs-public/conformance/rig_viam.sh`](../../pvs-public/conformance/rig_viam.sh) runs the adapter conformance cases
against this interposer with viam-server's `fake` base as the robot. It needs Docker, the Issuer evaluation image
and the Core tools image of an evaluation bundle, and network access for the two image builds. The script's
header lists the commands. The registry row of this adapter in [`spec/ADAPTERS.tsv`](../../spec/ADAPTERS.tsv)
states how many cases of the adapter contract were executed and lists every case that was skipped, with the
reason for each skip. Rows named `RIG-…` check the rig itself and are not counted as cases. The rows of the
maintainer's last run are in [`spec/reports/viam/mac-arm64.json`](../../spec/reports/viam/mac-arm64.json).

## Trademarks and relationship to Viam

Viam is a trademark of Viam, Inc. This adapter is an independent implementation that speaks the public Viam API
(`go.viam.com/api`, Apache-2.0). It is not affiliated with, sponsored by or endorsed by Viam.
