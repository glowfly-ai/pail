# Changes

## 0.2.6

Changes since 0.2.5. The token format and the wire messages are unchanged. Read "Upgrading from
0.2.5" before you run a plan or an operator procedure written for 0.2.5.

### Permits that end, and steps that are counted done

- A step that outlasts its token. When a token expires before its step's duration has passed,
  the gate ends the step without reporting it complete, and the Issuer does not serve the next
  step. A step's duration is its own, capped by the `step.max_duration_s` of its skill's envelope
  in the skill registry; a step without a duration of its own (0, unset or negative) takes the
  envelope's value, and a plan whose step has neither is refused when it is submitted.
- A stop that no command caused. When the gate's periodic check ends a permit (the plan was
  cancelled, the token expired, the robot agent stopped answering), that decision is reported to
  the Issuer once, and the report is sent again until it is confirmed.
- A step that ends while tokens are withheld. While the Issuer withholds tokens from a robot
  (safe stop, lockdown, a lapsed attestation, an operator hold), a step that ends is not accepted
  as done, and its plan ends.
- A step that ends on time. In the ROS 2 gate, a command that arrives at the moment a step's
  duration ends is no longer refused and reported as a step-duration violation; the step is
  completed first.
- The C ABI. `pail_gate_command` is unchanged: a command that arrives after a step's duration and
  before the adapter's next tick is refused as a step-duration violation. The adapter contract
  now states this and asks an adapter to tick before it hands the gate a command.

### Safe stop

- Scope. A forgery-class report puts the reporting robot under a safe stop, not the whole
  Issuer. `Unlock` releases the robot it names. An Issuer that cannot write its own record, and a
  revoked signing key, still stop every robot.
- Robots inside a delegated window. When the Issuer enters an issuer-wide safe stop or a
  lockdown, and when an operator hold begins, it tells the robots concerned to put their
  delegated window down (every robot that holds a chain, or the robots the hold names). A
  gateway that receives the beacon puts the window down, so the robot is refused at its gate's
  next recheck instead of at the end of its window. The beacon is sent once at the transition
  and is best-effort; a gateway that misses it is withheld at its next call to the Issuer.
  Before 0.2.6 the beacon was sent only when a robot's required attestation lapsed. That the
  beacon is sent and received was observed on a running software stack at a lockdown; the stop
  time of a robot inside a window was not measured.
- An Issuer deadlock is fixed: a chain that was rebuilt after a change of the world model took
  the chain lock and the operator-hold lock in the opposite order to every other path.

### Adapters

- gRPC interposer for Viam's wheeled-base API. Its source, its build recipe and its conformance
  rig are part of PAIL Core. No image or binary of it is in the bundles. It was tested with
  viam-server's fake base only, not with hardware; 8 of the 20 conformance cases are executed on
  it and 12 are skipped, each with its reason in the adapter registry. Its guide lists its
  limits: plaintext links, no authentication towards the robot, no observe mode, a safety feed
  that is the liveness of the robot link. viam-server (AGPL-3.0) is not included; the rig
  downloads it on the machine it is run on.
- Microduck example adapter. Calls to the gate library are serialised, and one decision is
  taken and handled at a time, so that a command's refusal cannot be recorded ahead of the step
  completion it follows. A stop that the step timer finds (a clock fault) is reported to the
  Issuer. The adapter ticks the gate before a command while the Issuer answers.

### ROS 2 Jazzy and Isaac Sim 6.2.0

- A gate image for ROS 2 Jazzy is delivered beside the bundle as an optional fourth image. A
  TurtleBot3 evaluation does not need it; the Isaac Sim 6.2.0 profile with ROS 2 Jazzy does.
- The Isaac guide states the combination that was measured on development sources and that a
  sealed bundle was not measured.

### Evaluation tools and guides

- `doctor`. A time service (chronyd) that was started less than 240 s ago is reported as
  `CLOCK_NOT_SETTLED` (a warning), also when its samples already look settled. The figure is a
  bound chosen to cover the three corrections that were measured after a restart.
- Demo judges. The TB3 and Microduck judges wait up to 45 s for a first pose before any scene
  and end `NOT_READY` (exit 3) without a verdict when none comes.
- `submit_plan` can print its result as JSON: the status, the whole refusal record, and for
  each step the token id, the deadline and the speed limits.
- Bootstrap bundle. `load --images-dir` checks the archives where it was told to find them.
- Guides. The hardware guide states that the hardware console records outside the recording
  budget and that the longest single forward instruction is about 1.46 m. The adapter guide
  names `--allow-emulation` for exploring a bundle of the other architecture. `API_SURFACES`
  describes what each safety level does to a step in progress and to the next permit.

### Upgrading from 0.2.5

- A plan step without a duration of its own (0, unset or negative) takes the `step.max_duration_s`
  of its skill's envelope; a step that has neither is refused at submission. Give every step a
  duration, or list `step.max_duration_s` in the envelope of its skill.
- A forgery-class report now stops one robot. A procedure that relied on the whole Issuer
  stopping after such a report has to look at the robot named in the record.
- After a safe stop, a lockdown or an operator hold, a robot that holds a delegated window can
  stop before the end of that window. A step that ends during such a stop is not counted as
  done and its plan ends: submit a new plan after `Unlock` or after the hold is released.
- An adapter built from the 0.2.5 Microduck example should take the two fixes above: hold the
  gate handle's lock for the whole call, and tick before a command.
