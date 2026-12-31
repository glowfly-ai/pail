# Installing the robot-side components from Debian packages

This guide installs the PAIL gate, the motion bridge and the robot agent on a robot that runs Ubuntu and ROS 2, as
Debian packages managed by systemd. It is an alternative to the Docker deployment; the Docker images are still
provided and remain the first way to try PAIL.

This release is installed from the offline bundle. No online apt repository is provided for this release.

These packages are a preview; package and command names may change. They have not yet been tested on a physical robot.
They were tested on Ubuntu virtual machines with a real systemd and in containers.

## 1. What gets installed

`apt-get install pail-robot` installs the packages marked "yes" below. The two developer packages are in the
repository for building against the library and are never pulled in by `pail-robot`. `<distro>` is `humble` on
Ubuntu 22.04 and `jazzy` on Ubuntu 24.04.

| Package | Installed by `pail-robot` | What it holds |
|---|---|---|
| `pail-robot` | yes | the units `pail-gate.service` and `pail-bridge.service`, the example policy and skill registry, the DDS loopback profile, this guide |
| `pail-robot-agent` | yes | the robot agent and its unit `pail-robot-agent.service`, `pail.target`, the `pail` service user, the setup command `pail-setup` |
| `ros-<distro>-pail-robot` | yes | the launch file that starts the gate and the bridge |
| `ros-<distro>-pail-pep-gate` | yes | the gate node and its start script |
| `ros-<distro>-pail-motion-bridge` | yes | the motion bridge node and its start script |
| `ros-<distro>-pail-msgs` | yes | the PAIL ROS messages |
| `ros-<distro>-pail-deploy-guard` | yes | the start checks shared by the two start scripts, and the deployment guard |
| `ros-<distro>-pail-action-observer` | no (optional) | the action observer node and its start script |
| `pail-action-observer` | no (optional) | the service and the user of the action observer |
| `ros-<distro>-pail-gate` | no (developer) | the decision library, its headers and CMake files |
| `ros-<distro>-pail-proto` | no (developer) | the wire format definitions |

`pail-robot` requires the ROS packages of exactly its own version, so the seven packages are always upgraded
together.

## 2. Before you start

- Ubuntu 22.04 with ROS 2 Humble, or Ubuntu 24.04 with ROS 2 Jazzy, on arm64 or amd64.
- The ROS 2 apt repository. The second block below adds it when it is missing.
- Clock time synchronisation. The gate and the agent start after `time-sync.target`. Enable
  `systemd-time-wait-sync.service` so that this target waits for the first synchronisation. On a board without a
  battery clock, a gate started on a clock that is behind refuses with exit 78 and `ERR_CLOCK_DRIFT` instead of
  running.
- Three files copied to the current folder on the robot:
  - the one bundle of this release for the robot's ROS 2 distribution and architecture,
    `PAIL-apt-<version>-<distro>-linux-<arch>.tar` (`humble` on Ubuntu 22.04, `jazzy` on Ubuntu 24.04). Each
    bundle holds the packages of one distribution only; the values block below picks it from the Ubuntu version;
  - `RELEASE-SIGNING-KEY.pub`, the release public key, from the Core source of the same release;
  - the robot configuration folder made by the operator: certificates, the keyring bundle and its root key, the
    policy, the skill registry and the SROS2 keystore. `pail-setup install` names anything that is missing or wrong
    and refuses with exit 78. The operator makes this folder on the operator PC with `issuer_host.sh robot-config`,
    as described in `examples/tb3/HARDWARE.md`.
- The release key fingerprint. Take it from the "Release signing key" section of `SECURITY.md` in the public
  repository and from the release page, not from a file inside the bundle. The first block below holds the
  fingerprint of the current release key; compare it with those two copies.

The blocks below are run in order in one shell, as a user who can use `sudo`.

## 3. Install

Set the values for this robot and this release:

```sh
# Values for this robot and this release. Change them before you run the next blocks.
ROS_DISTRO="$(. /etc/os-release; case "$VERSION_ID" in (22.04) echo humble ;; (24.04) echo jazzy ;; (*) echo "STOP: Ubuntu $VERSION_ID has no PAIL bundle (22.04 Humble, 24.04 Jazzy)" >&2 ;; esac)"
PAIL_BUNDLE="$(ls "$PWD"/PAIL-apt-*-"$ROS_DISTRO"-linux-"$(dpkg --print-architecture)".tar)"
PAIL_RELEASE_KEY="$PWD/RELEASE-SIGNING-KEY.pub"
PAIL_RELEASE_FINGERPRINT=8917d27e9c68e0e88538177c76279db450ad615ffe00a58f338a45474f318a17
PAIL_CONFIG="$HOME/robot-config"
PAIL_ISSUER=192.0.2.10:50064
```

Install the tools the next blocks use and add the ROS 2 apt repository if it is not set up yet. `openssl` comes with
`ca-certificates`; a minimal system or a container may not have it before this step.

```sh
# Tools for the bundle check, and the ROS 2 apt repository when it is missing.
sudo apt-get update
sudo apt-get install -y --no-install-recommends ca-certificates curl gnupg python3
if ! grep -rqs 'packages.ros.org/ros2' /etc/apt/sources.list /etc/apt/sources.list.d/; then
  . /etc/os-release
  sudo curl -fsSL https://raw.githubusercontent.com/ros/rosdistro/master/ros.key -o /usr/share/keyrings/ros-archive-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/ros-archive-keyring.gpg] http://packages.ros.org/ros2/ubuntu $VERSION_CODENAME main" | sudo tee /etc/apt/sources.list.d/ros2.list
fi
```

Check the bundle and place it. The block computes the fingerprint of the release key you copied and compares it
with the published one, checks the signature of the bundle manifest with OpenSSL, refuses a manifest marked as not
for release or as signed with a throwaway test key, and compares every file with the manifest using `sha256sum`.
If any check fails, the block prints a line that starts with `STOP` or the failing command's error, and places
nothing; the next blocks then find no PAIL repository. The repository is copied with modes that let the apt
download user `_apt` read it, also when your `umask` is `077`.

This check shows that the files are the ones the publisher signed with the release key.
It does not show that the software is free of defects, and it does not protect a robot whose release key file and
fingerprint were both replaced.

```sh
( set -e  # check the bundle with what is outside it; place it only when every check passes
  FPR=$(openssl pkey -pubin -in "$PAIL_RELEASE_KEY" -outform DER | tail -c 32 | sha256sum | cut -d' ' -f1)
  [ "$FPR" = "$PAIL_RELEASE_FINGERPRINT" ] || { echo "STOP: the release key fingerprint is $FPR, not the published one"; exit 1; }
  T=$(mktemp -d)
  tar -xf "$PAIL_BUNDLE" -C "$T"
  openssl pkeyutl -verify -pubin -inkey "$PAIL_RELEASE_KEY" -rawin -in "$T/PAIL-apt-manifest.json" -sigfile "$T/PAIL-apt-manifest.json.sig"
  python3 -I -c '
import json, sys
m = json.load(open(sys.argv[1]))
if m.get("kind") != "PAIL apt repository" or m.get("verdict") != "PASS":
    sys.exit("STOP: not a release repository: %s %s" % (m.get("kind"), m.get("verdict")))
if "not_for_release" in m:
    sys.exit("STOP: the bundle is marked not for release")
if m.get("repository_key") == "throwaway":
    sys.exit("STOP: the repository is signed with a throwaway test key")
if not sys.argv[2] or m.get("distro") != sys.argv[2]:
    sys.exit("STOP: the bundle is for %s, this robot runs %s" % (m.get("distro"), sys.argv[2] or "no supported distribution"))
for name, f in sorted(m["files"].items()):
    print(f["sha256"] + "  " + name)
' "$T/PAIL-apt-manifest.json" "$ROS_DISTRO" > "$T.sha256"
  (cd "$T" && sha256sum --check --strict --quiet "$T.sha256")
  [ "$(find "$T" -type f | wc -l)" -eq "$(($(wc -l < "$T.sha256") + 2))" ] || { echo "STOP: the bundle has files the manifest does not list"; exit 1; }
  [ -z "$(find "$T" ! -type f ! -type d)" ] || { echo "STOP: the bundle has links or special files"; exit 1; }
  sudo rm -rf /srv/pail-repo.new
  sudo cp -R "$T" /srv/pail-repo.new
  sudo chmod -R a+rX /srv/pail-repo.new
  sudo rm -rf /srv/pail-repo
  sudo mv /srv/pail-repo.new /srv/pail-repo
  sudo install -D -m 0644 /srv/pail-repo/pail-archive-keyring.gpg /etc/apt/keyrings/pail-archive-keyring.gpg
  . /etc/os-release
  echo "deb [signed-by=/etc/apt/keyrings/pail-archive-keyring.gpg] file:/srv/pail-repo $VERSION_CODENAME main" | sudo tee /etc/apt/sources.list.d/pail.list
  echo "PAIL bundle checked and placed"
)
```

Install the packages:

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends pail-robot
```

The packages enable and start nothing. No PAIL service runs until `pail-setup install` below enables and starts
`pail.target`. A service started by hand before that exits with 78 and a line `PAIL PREFLIGHT FAIL` (gate, bridge) or
`PAIL STARTUP REFUSED` (agent) in its journal, and systemd does not restart it.

Install the robot configuration and check the result:

```sh
sudo pail-setup install --config "$PAIL_CONFIG" --issuer "$PAIL_ISSUER"
sudo pail-setup check
```

`pail-setup install` checks the whole folder before it changes anything, places it under `/etc/pail`, starts the
services and runs `pail-setup check` at the end. Its exit codes:

| Exit | Meaning |
|---|---|
| `0` | installed and started; the check found no failing line |
| `1` | another failure, for example a service that did not become ready; the previous configuration is put back, and the message says so when that is not possible |
| `2` | installed and started, but the check found problems; the previous configuration is already gone, so install the previous folder again to go back |
| `64` | wrong command line |
| `78` | the configuration is refused; nothing was changed. The line `PAIL SETUP REFUSED:` names the check |

The keystore that `ros2 security` creates holds each `key.pem` with mode 0644. `pail-setup install` refuses private
keys that others can read; set them to 0600 in the configuration folder first.

`pail-setup check` prints one line per check (CK-1 to CK-8) with PASS, WARN, FAIL or SKIP and exits 0 when no line
fails. `pail-setup status` shows the package version, the profile, the robot name, the services and the remaining
periods of the certificates and the keyring bundle. The logs are in the journal: `journalctl -u pail-gate`,
`-u pail-bridge`, `-u pail-robot-agent`.

## 4. The other ROS nodes on the robot

The gate and the bridge read `/etc/pail/ros.env`: the `ROS_DOMAIN_ID` and the DDS profile (by default UDP on
127.0.0.1 only, without shared memory). Start the robot's other ROS nodes, for example the drive driver, with the same
values so that they reach the gate. Only root and the group `pail` can enter `/etc/pail`, so read the file in one of two
ways. In a systemd unit, add `EnvironmentFile=/etc/pail/ros.env`; the service manager reads it. Its values win:
`Environment=` lines do not override it, so put values of your own in a second `EnvironmentFile=` after it. In the
shell of another user, use a copy; the file holds no secret. Make the copy again after `pail-setup install` changes the
configuration. Do not add users to the group `pail`: that opens the other configuration files too. With SROS2 on, the
nodes need their enclaves: `export-enclaves` copies them out of the configuration folder to a folder owned by their
user.

```text
sudo install -m 0644 /etc/pail/ros.env ~/pail-ros.env
set -a; . ~/pail-ros.env; set +a
sudo pail-setup export-enclaves --config "$PAIL_CONFIG" --to /home/robot/pail-enclaves --owner robot
export ROS_SECURITY_KEYSTORE=/home/robot/pail-enclaves
```

In a unit of the same node:

```text
[Service]
EnvironmentFile=/etc/pail/ros.env
EnvironmentFile=/etc/robot/drive-ros.env
```

with `ROS_SECURITY_KEYSTORE=/home/robot/pail-enclaves` in `/etc/robot/drive-ros.env`.

### Start order and links between the programs

With SROS 2, two programs exchange nothing until their handshake has finished, and a handshake that did not finish is
not tried again by the middleware. Programs that join the robot's ROS 2 network at the same moment overrun each other:
on a TurtleBot3 (Raspberry Pi 3B+, nine programs) a start of all of them at once left a handshake unfinished in 4 of 5
starts; started 13 s apart, in 0 of 5. Four things follow.

**The PAIL programs start one after another.** The units start the bridge, then the gate, then the action observer,
13 s apart. A program that is restarted alone is not delayed. One exception, measured with systemd 249: the spacing is
an `ExecStartPost` wait, and when a program stops inside that wait, systemd acts only when the wait is over, so the
restart comes up to 18 s after the stop instead of 5 s. To change the spacing, set `PAIL_START_SPACING_S` in
`/etc/pail/bridge.env` and `/etc/pail/gate.env` (0 = no spacing). Where you can, start the robot's own ROS nodes apart
from each other too: their handshakes with each other are theirs, and PAIL cannot repair them. Where all containers are
started at once and no script spaces them, give each PAIL container `PAIL_START_DELAY_S` (whole seconds, 0 to 300; it
is repeated at every restart of that container).

**A program that misses a link it needs starts again.** The gate needs a subscriber of `/safe_cmd_vel` (the bridge), a
publisher of `/pail/evidence` and, when the policy asks for it, a publisher of `/pail/safety_state`. The bridge needs a
subscriber of its output (the drive driver). When such a link is missing for 90 s after the program's start (45 s once
all links were there earlier in this boot), the program leaves with exit status 75 and systemd starts it again
(`Restart=on-failure`; status 78, a wrong configuration, is still not restarted). It does so at most three times, never
while a permit is live; after that it stays up and reminds once a minute. The journal shows:

```text
PAIL_GATE_RELINK attempt=1/3 missing=bridge waited_s=90 — leaving to be started again (exit 75)
PAIL_GATE_LINK_OK after_attempts=1
PAIL_GATE_LINK_STUCK missing=bridge attempts=3 — not trying again; start the missing program or restart the robot's programs
```

The bridge writes the same lines with `PAIL_BRIDGE_RELINK`, `PAIL_BRIDGE_LINK_OK` and `PAIL_BRIDGE_LINK_STUCK`. The
status of each program carries `link_guard_state` (`ok`, `waiting`, `gave_up`, `off`). A robot without an evidence
program sets `PAIL_LINK_GUARD_REQUIRE=bridge,safety` in `/etc/pail/gate.env`; `PAIL_LINK_GUARD=off` switches the restarts off
and leaves the reports. In a container, give the gate and the bridge a restart policy (`--restart on-failure:5`):
without one a program that left stays down. The action observer does not restart: when a source stays unconnected for
60 s it leaves the ROS 2 network and joins again (`spec/ACTION_RECORD.md`).

**The gate does not send commands to nobody.** While no program subscribes `/safe_cmd_vel`, the gate answers every
command with BLOCK `ERR_OUTPUT_UNHEARD`; it looks up no permit and spends none. A permit that is held when the last
subscriber goes is stopped, with a stop record of that reason.

**Both rules are rules of the enforce chain.** With `gate_mode: observe` in the
policy the wiring is a tap: the base reads the commands itself, the bridge is not run and nothing subscribes the
gate's output. The gate then judges and records every command although no program subscribes `/safe_cmd_vel`. The
links it needs are the evidence and the safety feed only (a robot without an evidence program sets
`PAIL_LINK_GUARD_REQUIRE=safety`), and it refuses to start when `PAIL_LINK_GUARD_REQUIRE` names `bridge`. The packages
do not set up a tap: `pail.target` starts the bridge, which stands down when the policy says so, and the wiring of the
base is not theirs. The steps of a switch are in the next section.

**Cores for the gate (optional).** While another program joins the network every program is busy with it, and the
gate's judgments can take longer. With the gate and the robot agent alone on two of the four cores, judgments over
10 ms while a program joined went from 42 to 6 on the TurtleBot3 (five drives each); what the other programs lose on
the remaining cores was not measured. A drop-in for each of the two units:

```text
# /etc/systemd/system/pail-gate.service.d/cpu.conf  (and the same for pail-robot-agent.service)
[Service]
CPUAffinity=2 3
```

### Switching between enforce and observe

The mode of a robot is one line of `/etc/pail/policy.yaml`, `gate_mode`: `enforce` (also when the line is absent) or
`observe`. Enforce mode is for operation: the gate stands between the commands and the base. Observe mode is for
evaluation, for example a proof of concept before a robot is put under enforcement: the base reads the commands
itself, and the gate judges and records them and holds nothing back. The packages install either mode. Observe mode
is not the action observer of a later section: that program records what the robot did and runs in either mode. This
section says what changes with the mode and how to switch, so that a robot on which only a part of a switch was made
is refused or seen at once.

The gate reads the mode once, at its start. A switch is a new installation of the configuration and a restart, and
these things change together:

| What | enforce | observe | Who changes it |
|---|---|---|---|
| `gate_mode` in the policy | `enforce`, or no line | `observe` | The operator, in the configuration folder. |
| The topic the base driver subscribes | `/drive_cmd_vel` (the bridge's output) | `/cmd_vel` (the commands themselves) | Whoever keeps the base driver's launch file. |
| The base driver's SROS 2 permission | subscribe `/drive_cmd_vel`, not `/cmd_vel` | subscribe `/cmd_vel` | The operator, in the keystore of the configuration folder. |
| The bridge | runs | stands down: one line `PAIL_BRIDGE_STAND_DOWN`, exit status 0, not started again | Nobody: the bridge reads the policy. |
| What a stop from PAIL reaches | the wheels, through the bridge | the record only | It follows from the rows above. |

A robot on which only a part was changed is in one of four states:

| Policy | The base driver reads | What happens | How it shows |
|---|---|---|---|
| enforce | `/drive_cmd_vel` | Commands are gated. | `pail-setup check` passes. |
| observe | `/cmd_vel` | Commands are judged and recorded, not gated. | `THIS ROBOT DOES NOT GATE COMMANDS` is the first line of `pail-setup status` and `pail-setup check`. |
| observe | `/drive_cmd_vel` | The bridge stands down, the base receives nothing, the robot does not move. | At once: the robot stays still, and the bridge's journal holds `PAIL_BRIDGE_STAND_DOWN`. |
| enforce | `/cmd_vel` | The base takes the commands around the gate. The robot moves ungated while the gate reports that it gates. | SC-16 at installation. After the start, `pail-setup check` fails its line CK-3. |

The last state is the dangerous one: nothing stops, and no start-up line of the gate shows it. Two checks look for it.
`pail-setup install` refuses, with an enforce policy, a configuration folder in which an enclave other than the gate's
may subscribe `/cmd_vel` (SC-16). It reads the configuration folder only: it does not see enclaves that were exported
earlier and not exported again, and it has nothing to read on a robot without SROS 2. `pail-setup check` reads what
the running gate reports: once a second the gate writes how many programs subscribe `/cmd_vel` (`cmd_subscribers` in
its `PAIL_GATE_IO` line), and on an enforce robot any number above one, the gate itself, fails CK-3. So run
`pail-setup check` after every switch, while the base driver is running.

From observe to enforce (the gate begins to hold commands back). The base driver is moved first: while the policy
still says observe, no program publishes `/drive_cmd_vel`, so the robot cannot move between the steps.

1. Stop the robot and wait until no permit is live. The switch restarts the gate, and a permit it holds ends there.
2. On the operator PC, make a new configuration folder of enforce mode (`issuer_host.sh robot-config DIR`) and copy it
   to the robot: its `policy.yaml` has no line `gate_mode: observe`, and the base driver's permission has no
   subscribe grant for `/cmd_vel`.
3. On the PC of the Issuer, tell the Issuer that the robot enforces: `issuer_host.sh robot-mode enforce`, then restart
   the Issuer (`issuer_host.sh down`, `issuer_host.sh up`). The Issuer reads its mode list at its start only.
   Until the robot itself is switched (the steps below) its reports still carry the old mode: the Issuer records one
   mismatch for this robot and the operations dashboard shows it. The mark goes away when the robot reports the new
   mode.
4. Export the enclaves from the new folder to a new place (`pail-setup export-enclaves`), point the base driver at
   it, make it subscribe `/drive_cmd_vel`, and restart it. Delete the folder exported before: it holds the permission
   of observe mode. The robot does not move now.
5. Run `sudo pail-setup install --config "$PAIL_CONFIG" --issuer ADDR` without `--accept-observe`. It prints
   `MODE CHANGE: observe -> enforce`. When an enclave may still subscribe `/cmd_vel` it refuses (SC-16) and changes
   nothing. A program that only records the commands is named with `--allow-command-reader NAME`: it receives the
   commands unfiltered, and `pail-setup status` shows the name from then on.
6. Verify with `sudo pail-setup check` while the base driver runs. It passes and does not print the observe line;
   CK-3 fails when a second program subscribes `/cmd_vel`.

From enforce to observe (the gate stops holding commands back). The installation comes first: the bridge stands down,
so the robot cannot move until the base driver is moved.

1. Stop the robot and wait until no permit is live.
2. On the operator PC, make a new configuration folder of observe mode
   (`issuer_host.sh robot-config DIR --mode observe`) and copy it to the robot: its `policy.yaml` has the line
   `gate_mode: observe`, and the base driver's permission has the subscribe grant for `/cmd_vel`.
3. On the PC of the Issuer, tell the Issuer that the robot observes: `issuer_host.sh robot-mode observe`, then restart
   the Issuer (`issuer_host.sh down`, `issuer_host.sh up`). The Issuer reads its mode list at its start only.
   Until the robot itself is switched (the steps below) its reports still carry the old mode: the Issuer records one
   mismatch for this robot and the operations dashboard shows it. The mark goes away when the robot reports the new
   mode.
4. Run `sudo pail-setup install --config "$PAIL_CONFIG" --issuer ADDR --accept-observe`. Without the option it
   refuses (SC-15): one line in a configuration folder must not switch the gating off unnoticed. It prints
   `MODE CHANGE: enforce -> observe` and `mode: observe — THIS ROBOT DOES NOT GATE COMMANDS`.
5. Export the enclaves from the new folder to a new place, point the base driver at it, make it subscribe `/cmd_vel`,
   and restart it.
6. Verify with `sudo pail-setup check`. It prints `THIS ROBOT DOES NOT GATE COMMANDS` first; its line CK-2 expects
   the bridge not to run, CK-4 expects the bridge's `PAIL_BRIDGE_STAND_DOWN` line, and CK-3 fails when the gate itself
   started in the other mode.

A proof of concept in observe mode. The robot keeps driving as it does today, and the gate tells what enforce mode
would have held back.

1. On the operator PC, make the configuration folder of observe mode: `issuer_host.sh robot-config DIR --mode observe`
   (`examples/tb3/HARDWARE.md`, section 3). When the base driver's enclave is not called `driver`, name it with
   `--driver-enclave NAME`.
2. On the PC of the Issuer, tell the Issuer that the robot observes: `issuer_host.sh robot-mode observe`, then restart
   the Issuer (`issuer_host.sh down`, `issuer_host.sh up`).
3. On the robot, install the folder: `sudo pail-setup install --config DIR --issuer ADDR --accept-observe`.
4. Leave the base driver on `/cmd_vel`. With SROS 2, give it its enclave from the same folder
   (`pail-setup export-enclaves`), so that it holds the permission of observe mode.
5. Run `sudo pail-setup check`. It prints `THIS ROBOT DOES NOT GATE COMMANDS` first, and no line fails.
6. Drive the robot as usual, with its plans submitted to the Issuer: without a plan the gate judges every command a
   refusal for lack of a permit, which says nothing about the robot. Then read the result on the PC of the Issuer.
   Build `uir_report` from the Core source (`go build ./cmd/uir_report` in `cloud/`) and run it with `-dir` on the
   Issuer's journal folder (`$PAIL_HW_STATE/blackbox`). Its observe part counts the judged commands, the refusals by
   reason, and the stretches in which enforce mode would have stopped the robot. A report that the Issuer recorded
   twice, or that arrived twice, is counted once, and the report says how many records it left out. The text of the
   report is Korean in this release, except the lines about the records it left out, which are English; `-json`
   prints the same numbers as JSON.

What to know about observe mode:

- A stop from PAIL does not reach the wheels of an observing robot: the bridge is the program that stops the base,
  and it is not running. Keep the robot's own stop in reach.
- One Issuer serves robots in both modes. It handles the reports of an observing gate as it handles those of a gating
  one: a reported step completion is accepted and uses up that step of the plan. An observing robot on the Issuer of
  robots in operation has its plans and its records there; the gate's decision reports carry the mark observe.
- The Issuer keeps a list of the robots an operator registered as observing (`PAIL_ROBOT_MODES_FILE`;
  `issuer_host.sh robot-mode` writes it, and the Issuer reads it at its start). The list changes no decision of the
  Issuer. When a robot reports a mode other than its registered one, the Issuer writes a record into its journal, and
  the operations dashboard shows a warning for a robot that is registered as enforcing and reports observe, and a note
  for the opposite case; the Issuer goes on issuing. When the registered mode of a robot changed, the Issuer at its
  next start cancels the plan of that robot that is still live. A change of the list needs a restart of the Issuer.
  While the Issuer is down it serves no robot.
- On the operator PC, the permission that lets the base driver read `/cmd_vel` is in the configuration folder of
  observe mode only: the operator's keystore keeps the permission of enforce mode, and `pail-setup install` refuses
  that folder for an enforce policy (SC-16). On the robot it is also in the enclave folder exported for the base
  driver, until that folder is deleted.
- `pail.target` still starts the bridge. It reads the policy file the gate reads (`PAIL_POLICY_FILE` in
  `/etc/pail/bridge.env`) and stands down by itself. A file it cannot read, a missing line and any other value leave
  it in the enforce chain.
- In containers, give the gate and the bridge the same policy file and the restart policy `on-failure:5`. With
  `always` or `unless-stopped` a bridge that stood down is started again and again.
- After a switch to enforce every command passes two more programs. On a TurtleBot3 (Raspberry Pi 3B+) the median
  delay of a command went from about 5 ms to about 21 ms. A period of observing predicts the gate's verdicts, not this
  timing.
- A rig that runs the status sockets (`PAIL_ROBOTOPS_STATUS_SOCKET`) and keeps a readiness declaration has one more
  check: `core_readiness.py` (`examples/common` of the source tree) compares the declared arrangement with the gate's
  mode and with the nodes that subscribe `/cmd_vel`, by name, and answers `MODE_MISMATCH` or
  `UNDECLARED_COMMAND_READER`. It needs the rig's gateway probe and driver container, so it is not a check for a
  robot set up from these packages alone.

### Observing the machine's own software (optional)

The robot agent can record when software of the machine manufacturer changes on the robot, for example the firmware or
the zone file of a safety controller. It is off until a manifest names the files to observe. The agent then records
what changed and when; it does not judge whether a change was authorized, and it never changes, blocks or installs
that software. The records do not affect any permit.

```text
sudo cp /usr/share/pail/examples/oem_software.yaml /etc/pail-oem/oem_software.yaml
sudoedit /etc/pail-oem/oem_software.yaml
sudo -u pail pail_robot_agent --check-software
sudo systemctl restart pail-robot-agent
```

`--check-software` reads the manifest and every file it names and prints one line per component: `OK`, `WARN` or `FAIL`.
It changes nothing. It exits 0 when no line fails, 1 when one does, 2 when the agent would refuse the manifest. The
user `pail` must be able to read the files. Files under `/home`, `/root`, `/run/user`, `/tmp` and `/var/tmp` cannot be
observed: the service does not see those folders.

`/etc/pail-oem` belongs to the machine manufacturer. `pail-setup install` and removing the packages leave the manifest
there. To turn the observation off, remove the manifest and restart the agent.

While it is on, `/run/pail-software` holds the last measurements (`software_local.json`), whether changes are still
waiting to be recorded (`software_status.json`), and a socket on which the manufacturer's update program can say who is
working on what. Only members of the group `pail-oem` can enter that folder. Give that group to the manufacturer's
programs, not the group `pail`.

### Recording what the robot was observed to do (optional)

A program of its own, the action observer, can record what was observed on the robot while a permit was live: how far
the wheels turned, how fast, and when the robot stood still again. It reads topics only. It is no evidence that the
robot did its task, and the permits, the gate and the bridge neither need it nor wait for it.

```text
sudo cp /usr/share/pail/examples/action_observation.yaml /etc/pail-oem/action_observation.yaml
sudoedit /etc/pail-oem/action_observation.yaml
sudo -u pail pail_robot_agent --check-actions
sudo apt-get install pail-action-observer
```

The observer has its own SROS 2 enclave, `/action_observer_1496780342`, and does not see `/etc/pail`. The number in the name is
chosen so that the observer answers in the SROS 2 handshake instead of asking: the asking side has about 1.2 s for its last
message, the answering side about 14 s (`scripts/sros2_handshake_order.py` shows the order of all enclaves). Give it the public part of the
keystore and its own enclave, and the ROS settings of the gate:

```text
sudo install -d -m 0750 -o root -g pail-observe /etc/pail-observe/sros2_keystore/enclaves
sudo cp -r /etc/pail/sros2_keystore/public /etc/pail-observe/sros2_keystore/
sudo cp -r /etc/pail/sros2_keystore/enclaves/action_observer_1496780342 /etc/pail/sros2_keystore/enclaves/governance.p7s /etc/pail-observe/sros2_keystore/enclaves/
sudo sh -c 'sed "s#/etc/pail/sros2_keystore#/etc/pail-observe/sros2_keystore#" /etc/pail/ros.env > /etc/pail-observe/observer.env'
sudo chown -R root:pail-observe /etc/pail-observe && sudo chmod -R u=rwX,g=rX,o= /etc/pail-observe
sudo systemctl restart pail-robot-agent
sudo systemctl enable --now pail-action-observer
```

A topic the configuration names must be allowed for `/action_observer_1496780342` in the SROS 2 policy; the policy of PAIL allows
`/joint_states`, `/odom` and `/drive_cmd_vel`. To turn the record off, run `sudo systemctl disable --now
pail-action-observer`, remove the configuration and restart the agent. The format is described in
[spec/ACTION_RECORD.md](../spec/ACTION_RECORD.md); the package installs a copy under `/usr/share/doc/pail-action-observer/`.

## 5. Renewing, upgrading, removing

- **Keyring bundle.** The agent fetches a newer bundle from the Issuer every 300 seconds by default and the gate
  takes it up without a restart. When the agent does not fetch bundles, put one in place with `pail-setup bundle`.
- **Certificates.** Certificates are renewed by hand: the operator makes a new configuration folder and you run
  `pail-setup install` with it again.
- **Upgrade.** Copy the new bundle and the release key, run the check block of section 3 again, then install the two
  host packages; the ROS packages of the same version come with them and the services restart.
- **Remove.** `pail-setup remove --yes` stops the services in order (gate, bridge, agent), disables `pail.target`
  and deletes `/etc/pail` and `/var/lib/pail`. Then purge all seven PAIL packages: the two host packages and the five
  ROS packages of your distribution (and, when it is installed, the action observer with its ROS package). Purging also removes a left `/etc/pail.staging`. Removing `pail-robot` alone
  stops `pail.target` and with it all three services: a robot without its gate does not drive. Removing
  `pail-robot-agent` also removes `pail-robot`, because `pail-robot` depends on it. To start the
  remaining services again, install the removed package and run `sudo systemctl start pail.target`. `pail.target`
  stays enabled until `pail-robot-agent` is purged: at the next boot it starts the services that are left, for example
  the agent alone. To keep it off, run `sudo systemctl disable pail.target`.
- **What stays.** Five libraries the packages pulled in (`libgrpc10`, `libgrpc++1`, `libprotobuf23`,
  `libabsl20210324`, `libc-ares2` on Ubuntu 22.04) stay installed. `sudo apt-get autoremove` removes them only when no
  other package needs them; read its list before you confirm. The system user and group `pail` stay, as Debian
  packages usually leave them: deleting a user leaves its files with a bare number as owner, and a later user can get
  that number. To delete it, first check that it owns no file (`sudo find / -xdev -user pail`). Only when that command
  prints nothing, run `sudo deluser --system pail` as a separate step. The repository of section 3 (the list
  `pail.list`, the keyring and the directory `/srv/pail-repo`) stays until you delete it. In the block below, the last
  four commands are optional: `autoremove`, then the three that delete the repository and refresh apt.

```text
sudo pail-setup bundle keyring_bundle.json
sudo apt-get update && sudo apt-get install pail-robot pail-robot-agent
sudo pail-setup remove --yes
sudo apt-get purge pail-robot pail-robot-agent ros-<distro>-pail-robot ros-<distro>-pail-pep-gate \
  ros-<distro>-pail-motion-bridge ros-<distro>-pail-deploy-guard ros-<distro>-pail-msgs
sudo apt-get autoremove
sudo rm -f /etc/apt/sources.list.d/pail.list /etc/apt/keyrings/pail-archive-keyring.gpg
sudo rm -rf /srv/pail-repo
sudo apt-get update
```

## 6. Development profile

`pail-setup dev` writes a development profile to `/etc/pail` and starts the gate and the bridge without keys. It is
not for production: the gate blocks every drive command, DDS security is off, and another process on the robot can
write to the drive topics. The development profile starts even when a policy value is outside its S10 range; it
reports the value and goes on, where a production start refuses with exit 78. `pail-setup dev` is refused when a
production configuration is installed; run `pail-setup remove --yes` first.

```text
sudo pail-setup dev
```

## 7. When an install was interrupted

`pail-setup install` builds the new configuration in `/etc/pail.staging` and exchanges it with `/etc/pail` at the
end. If an install was killed half way, the next install finds `/etc/pail.staging`, changes nothing, exits with 1 and
prints the folder together with a command that restores it and a command that discards it. The folder may be the half
copy of the interrupted install or the last configuration that worked; read the message before you choose.

## 8. Limits

- These packages are a preview; package and command names may change.
- They have not yet been tested on a physical robot.
- Certificates are renewed by hand.
- Do not run the Docker deployment and these packages on the same robot. Both start a gate and a bridge.
- Observe mode is for evaluation: an observing robot is not gated, and a stop from PAIL does not reach its wheels.
- If the same configuration is installed on two robots, the robots cannot tell. Only the Issuer side shows it.
- The guide assumes the ROS 2 apt repository and time synchronisation described in section 2.
