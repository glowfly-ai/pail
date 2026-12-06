# Changes

## 0.2.7

Changes since 0.2.6. The token format and the wire messages are unchanged.

### Plans and steps

- A negative step duration is refused when the plan is submitted: a step that states a negative
  `twist.duration_sec` gets `ERR_UNSUPPORTED_STEP_TYPE` and a reason that names the step. In
  0.2.6 the Issuer counted a negative duration as "not stated" and gave the step its skill
  envelope's `step.max_duration_s`. A duration of 0 or one left unset still takes the envelope's
  value, and a step that has neither is still refused.
- A negative limit in a step's `params_json` is refused the same way: a value below 0 under one of
  the skill's envelope names (for example `step.max_duration_s` or `sls.linear_mps`) gets
  `ERR_UNSUPPORTED_STEP_TYPE` and a reason that names the limit and the step. In 0.2.6 it was read
  as "not stated". A value of 0 still takes the envelope's value; other keys are not limits.

### Step completion reports

- The ROS 2 gate no longer sends the report that a step completed from its command thread under
  the 50 ms command-path deadline. The report goes to a bounded queue (64 reports) and leaves from
  its own thread under `PAIL_STEP_REPORT_DEADLINE_MS` per attempt (default 1000 ms, 50 to 5000).
  An unconfirmed report is sent again with the same report id, after a wait that grows from
  200 ms to 2 s, until it is confirmed. A report the Issuer refuses for good (for example the
  completion of a plan that was cancelled or replaced) is not sent again and is logged as a
  warning; otherwise the gate warns only when a report stays unconfirmed for 30 s or a full queue
  gives up its oldest report. In 0.2.6 a robot whose Issuer confirmed after about 0.3 s logged
  "not confirmed" at every completed step although the robot agent delivered the report.
- A command that the gate refuses as consumed while its step's completion report is still queued
  is published on `/pail/gate_state` as before and is no longer reported to the Issuer as a
  second report of that token.

### Microduck adapter

- When the adapter's lock on the gate handle is poisoned (a thread panicked while holding it),
  the tick and a safety observation now answer with a stop (`BLOCK`, `ERR_GATE_ABI`, not
  forwarded), so a held permit ends and `robot.stop` is sent. In 0.2.6 they answered nothing. The
  error is logged once.

### Demos

- The demo consoles write the control file at one size: every version is padded with spaces to a
  multiple of 4096 bytes. On macOS, Docker Desktop's shared folder can keep a replaced file's size
  for several seconds, so the demo processes read a new version cut at the old length and missed
  instructions for seconds (Microduck and TurtleBot3 scenes failed on macOS, not on Linux). The
  file is still plain JSON. The demo processes also read the file again, up to three times 10 ms
  apart, before they count a failed read.
- The demo judges save their result file after every scene, as the guides said; before, they saved
  it only at the start and at the end.
- Microduck scene 5: when the wait for motion to resume times out and the run recorded
  `control_unreadable` during that wait, the judge reports `NOT_MEASURED: the demo control file
  was unreadable on this host` instead of the bare timeout. The scene still fails.
- The TurtleBot3 hardware console (`hardware/console_hw.py`) takes `--recording-mode`,
  `--raw-budget-mib` and `--history-budget-mib`, as the software consoles do. Its copy of the
  robot side's records now stays within the budget (default: continuous recording in 1024 MiB,
  the oldest segments deleted); in 0.2.6 the copy grew without a limit. The files belong to the
  user who runs the console.

### Release verification

- `RELEASE.md` now passes `--expected-fingerprint "${PAIL_EXPECTED_FINGERPRINT:?…}"` in its Core
  ZIP verification command, as the evaluation bundle's README already does: obtain the
  fingerprint from the publisher outside every archive and set the variable before you run it.

### Diagnostics

- `doctor` says `reference: none yet` while chrony has not selected a reference (it printed the
  1970 epoch as an age before) and still warns `CLOCK_NOT_SETTLED`.
- On a host without `ps`, `doctor`'s clock row says that chronyd's start time is unknown and that
  the just-started check was skipped (it was skipped silently before).
- `doctor`'s `image-provenance` row says `not loaded` for an optional image that is not loaded,
  and `load state not checked` when the images row did not pass.

### Isaac Sim matrix judge

- The post-stop window passes a body that rests within the robot's tolerance: no drive command
  applied after the stop, reading jitter inside the classified envelope, and post-stop travel at
  or below the profile's new optional `judge.post_stop_coast_pass_m` (0 < value <= 0.02 m;
  `make_isaac_profile.py --post-stop-tolerance-m`). The tolerance is robot-specific; without it the
  judge uses 1 mm, chosen for the reference TurtleBot3 in simulation. Above the tolerance such a
  window is INCONCLUSIVE as before; travel above 0.02 m, an applied command or readings outside the
  envelope still fail. The window record names the classification and the tolerance used
  (`coast_pass_m`, `coast_pass_source`).

### TurtleBot3 floor run

- `examples/tb3/hardware/floor_run.py` reads stop times and distances on the robot clock (new
  `floor_measure.py`): F8 measures the safety feed's `UNSAFE` to the gate's `ESTOP`, F8b the travel
  after the planner took the stop, F5 the drive commands after the gate's refusal. The console's
  own values are still recorded, as `raw_cross_clock_*`, and are not judged. A value that cannot be
  read on the robot clock fails the step and is marked `not_measured`.
- The tool starts against a console that has been up for a while (it stopped with `409
  CURSOR_EXPIRED` before) and stops when events it had not read were evicted.
- `floor_run.py --tolerances FILE` sets this robot's precision limits and test space (distance and
  turn errors, translation during a turn, motion at rest, travel after a stop, space ahead and
  behind); without it the reference TurtleBot3's values apply. The zero-command safety limits
  cannot be set. A larger space also needs `--clear-space AHEAD,BEHIND`. The result records the
  limits, their source and the file's sha256.
- `examples/tb3/HARDWARE.md` §8: the floor row is a floor run of the 0.2.6 ARM64 bundle.

### Upgrading from 0.2.6

- Nothing in a plan, a token or an adapter has to change.
- A robot compose file written for 0.2.6 works as it is; `PAIL_STEP_REPORT_DEADLINE_MS` is
  optional.
- A hardware console run that relied on keeping every record must pass
  `--recording-mode preserve` (and a budget large enough for the run); the default now deletes the
  oldest segments when the budget is full.
