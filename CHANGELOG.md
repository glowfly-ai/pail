# Changes

## 0.2.11

Changes since 0.2.10. The token format and the checks of a permit are unchanged. The gate has one new refusal
(`ERR_OUTPUT_UNHEARD`, below). The connection to the Issuer gains two report calls (`ReportSoftware`,
`ReportActions`); neither can change an authorization. Read "Upgrading from 0.2.10" at the end before you upgrade.

### Reports and plans after a lost connection

- A robot whose report queue overflowed during an outage delivers its waiting reports again. In 0.2.10 the robot agent
  sent its summary of the dropped reports again and again and nothing behind it reached the Issuer. A robot in that
  state is freed by upgrading the robot agent or the Issuer; one of the two is enough.
- Reports that arrive while the queue overflows are no longer lost without being counted.
- Step completions that waited through an outage are sent in the order the steps ended. In 0.2.10 they left in no
  particular order, and the Issuer refused a step that arrived behind a later one: the plan went on, but its record
  showed fewer completed steps than the robot had done. A stop is sent ahead of waiting step completions; the
  completions behind it are then recorded as rejected.
- Cancelling a plan frees a robot that gets no new plan because the Issuer stopped in the middle of an operation (a
  power loss, a full disk). In 0.2.10 a cancel did not free the robot in most of the cases we tested. After a full
  disk, free space and restart the Issuer first. A new plan for such a robot is refused with the name of the plan to
  cancel. It can be sent again afterwards, under the same id unless it was itself the plan named. Nothing is released
  without a cancel. The rules are in `spec/CORE_COMM.md`; two exceptions are under Known limits.
- A plan that an operator cancelled no longer becomes active again by itself. With `revocation_hysteresis` in the
  policy, the Issuer could grant a plan again after the site had been quiet for a while, also when it had been
  cancelled in between.

### Observe mode

In observe mode (`gate_mode: observe`) the base reads the commands itself, and the gate judges and records them and
holds nothing back. It is the mode for an evaluation on a robot that keeps driving as it does today.

- `docs/INSTALL_APT.md` has two new parts: a proof of concept in observe mode, and how to switch a robot between
  enforce and observe.
- `issuer_host.sh robot-config DIR --mode observe` writes the configuration folder for a robot in observe mode.
  Before, the policy line and the signed permission of the base driver had to be made by hand.
- One Issuer serves robots of both modes. An operator registers which robots observe (`PAIL_ROBOT_MODES_FILE`,
  `issuer_host.sh robot-mode`). The Issuer reads the list when it starts, cancels the live plan of a robot whose
  registered mode changed, and records it when a robot reports the other mode.
- `pail-setup install` refuses an observe policy unless `--accept-observe` is given. It refuses an enforce policy when
  the SROS 2 permissions in the folder let a program other than the gate read `/cmd_vel`, unless
  `--allow-command-reader` names it. On an enforce robot `pail-setup check` fails when a second program subscribes
  `/cmd_vel` and no reader was named at installation; once one is named, it only prints the number.
  `pail-setup status` and `check` print `THIS ROBOT DOES NOT GATE COMMANDS` first on a robot in observe mode.
- The motion bridge stands down (exit 0) when the policy says observe.

### Starting the robot's programs

- With SROS 2, programs that join the network at the same moment can leave a security handshake unfinished; the two
  programs then exchange nothing. The packages now start the bridge, the gate and the action observer 13 s apart.
  `docs/INSTALL_APT.md` gives the measurements and the settings.
- A gate or a bridge that misses a program it needs for 90 s (45 s once all were there) leaves with exit status 75 to
  be started again, at most three times in a row and never while a permit is live. The gate needs the bridge (in
  enforce mode only), a publisher of `/pail/evidence` and, when the policy asks for it, the safety feed; the bridge
  needs the base driver. `PAIL_LINK_GUARD_REQUIRE` changes the gate's list and `PAIL_LINK_GUARD=off` turns the
  restarts off.
- In enforce mode the gate refuses a drive command with `ERR_OUTPUT_UNHEARD` while no program reads its output, and
  stops a permit that is live when the last reader leaves. Before, a permit could be spent and a step reported
  complete although nothing received the commands.
- The gate, the Microduck adapter and the gRPC interposer hash their own program file in pieces. The gate used to take
  about 30 MiB for it five minutes after its start and to keep them.

### New and optional on the robot

- The action observer (`pail-action-observer`) records what was observed on a wheeled robot while a permit was live:
  commands, wheel readings and stops, as one summary per permit (in parts above 60 s), and motion seen without a
  permit. It only reads, and it is off until it is configured. It is no evidence that a motion was safe. Format and
  limits: `spec/ACTION_RECORD.md`. It was tried on one TurtleBot3 with raised wheels; it has not been tried on a
  floor, on arms or on legged robots.
- The robot agent can record which versions and files of the robot maker's own software are installed, and when they
  change. It approves nothing. Without a manifest (`config/oem_software.example.yaml`) it observes none of that
  software; at each start the agent then reports only its own build and that the observation is off. When the manifest
  names a program that prints a running version, the agent reads only its first line; a line over 4,096 bytes is not
  used.

### Downloads and images

- The images are smaller. On a Linux ARM64 build of 2026-12-18 the four images together went from 1,133 MB to 638 MB
  (compressed), and the offline evaluation ZIP from 665 MB to 189 MB. The gate images hold no compiler any more and
  are based on `ros-core` instead of `ros-base`.
- The offline evaluation ZIP is the Microduck demo: it holds the Issuer and the Microduck images. The ROS 2 Humble
  gate for the TurtleBot3 demo and the NVIDIA examples is now a file of its own,
  `PAIL-Core-Gate-Humble-0.2.11-linux-arm64-image.tar` (`linux-amd64` for amd64). Without it `tb3` and `test-tb3` stop
  with `GATE_IMAGE_NOT_LOADED` and the name of the file. The gate for Ubuntu 26.04 stays the separate file
  `PAIL-Core-Gate-Lyrical-0.2.11-linux-arm64-image.tar`.
- `PAIL-Core-Runtime-…-images.tar`, which held the Microduck and the gate image together, is gone. Its place is taken
  by `PAIL-Core-Microduck-0.2.11-linux-arm64-image.tar` (`linux-amd64` for amd64) and the Humble gate file above.
- The Debian packages come in one bundle per ROS 2 distribution (Humble, Jazzy) and architecture:
  `PAIL-apt-<version>-<distro>-linux-<arch>.tar`.
- Removing the Debian packages also stops `pail.target`. `docs/INSTALL_APT.md` section 5 removes every package and
  says what stays.
- The gate image for Ubuntu 26.04 no longer holds `python3-setuptools`, whose bundled copies had two known
  vulnerabilities with a fix. The gate does not use it.
- The gate images for Ubuntu 24.04 (`login`, `passwd`) and Ubuntu 26.04 (`passwd`, `login.defs`) hold the fixed builds
  of these packages (CVE-2026-150246).

### Building the gate

- `docker/Dockerfile.gate` takes `PAIL_GATE_DUAL=auto|ON|OFF`. With `OFF` you build a gate for Ubuntu 26.04 that
  checks Ed25519 only and can run in a production profile. The delivered gate for Ubuntu 26.04 stays for the
  development profile, and the dual signature stays experimental (`docs/PQC_EXPERIMENTAL.md`).
- The gate image is built in two stages. For Jazzy or Lyrical pass `PAIL_ROS_RUNTIME_BASE` as well as `PAIL_ROS_BASE`;
  both default to Humble, and `examples/common/ros_distro.py` holds the pairs.

### Tools

- `uir_report` counts one report once. The Issuer writes a second record that confirms a report, and the tool counted
  both, so its counts of decisions were about twice too high. It also names confirmations, repeated reports and
  reports a robot had to drop. The JSON field `gate_decisions` is now the number of decisions; `gate_decision_records`
  is the number of records.
- The telemetry service answers `/v1/telemetry/software?v=2` per robot. Without `v`, or with `v=1`, the form of the
  answer for one robot is as before; its `robot_agent` row now shows the build the agent reports, and for several
  robots the answer says that it mixes them. Any other `v` is refused with HTTP 400.
- The Isaac Sim judge accepts one or two isolated wheel readings after a stop when no command was sent and the robot
  did not move on; continued motion still fails. For the readings it tolerates, the judge now also limits how far the
  robot turned, so a run that passed before can become INCONCLUSIVE. The rule is in `examples/nvidia/ISAAC.md`.
- The `PAIL_GATE_IO` line of the gate ends with a new field, `cmd_subscribers`. `blackbox_verify` prints one more
  retention value, `decision_data_years`; the policy may set it under `retention:`.
- `start_demo_rig.sh` (TurtleBot3) names the program that left when a start fails; it named the last program of its
  list. `up` also refuses a configuration folder that it cannot check.
- The dual-signature example (`examples/pqc`) starts one more stand-in program, which reads the gate's output and
  throws it away. Without it the gate of this release refuses every command of the example.

### Known limits

- `CancelPlan` names a plan and not a robot. When two robots use the same plan id, a cancel can act on the other
  robot, and a robot held by an unfinished operation may then stay held. Give every plan an id of its own across all
  robots.
- An Issuer up to 0.2.10 could grant a plan again while a report for it was unfinished. A robot that such a record
  already holds is not freed by a cancel. This is rare, and 0.2.11 makes no new records of this kind.
- A robot that holds a delegated window keeps it while it is cut off from the Issuer, until the window or the token
  ends. It learns of a stop when it is connected again.
- For ROS 2 Lyrical there is no image for Linux amd64 and there are no Debian packages.

### Upgrading from 0.2.10

- Plans, tokens and adapters do not have to change.
- A test or a rig that sends commands to a gate alone needs a program that reads `/safe_cmd_vel`; without one every
  command is refused with `ERR_OUTPUT_UNHEARD` in enforce mode.
- A robot without a publisher of `/pail/evidence` sets `PAIL_LINK_GUARD_REQUIRE=bridge,safety` for the gate (`safety`
  in observe mode). Otherwise the gate starts again three times and then reminds you once a minute.
- In a container, give the gate and the bridge a restart policy (`on-failure:5`). A program that leaves with exit
  status 75 stays down without one.
- A configuration folder with an observe policy, or with an enforce policy and another reader of `/cmd_vel`, is now
  refused by `pail-setup install`. The message names the option. Register robots that already observe with the Issuer;
  it records a warning for those that are not.
- A declaration for `examples/common/core_readiness.py` needs the new field `node` in the gate's component. Without it
  the answer is `GATE_NODE_UNDECLARED`.
- Scripts that download `PAIL-Core-Runtime-…-images.tar` need the two new names. The TurtleBot3 demo, the end-to-end
  runner, the NVIDIA examples and the image for a real TurtleBot3 need the Humble gate archive. On a robot, take the
  package bundle of its ROS 2 distribution.
- Numbers of `uir_report` from earlier releases do not compare with new ones.
- Going back to a 0.2.10 Issuer is possible. It holds a robot again that was freed in the ways 0.2.10 does not know;
  upgrade again to free it. Remove `retention.decision_data_years` from the policy first if you set it. Going back to
  a 0.2.10 robot agent can send reports a second time.
