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
  - the bundle of this release for the robot's architecture, `PAIL-apt-<version>-linux-<arch>.tar`;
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
PAIL_BUNDLE="$(ls "$PWD"/PAIL-apt-*-linux-"$(dpkg --print-architecture)".tar)"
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
for name, f in sorted(m["files"].items()):
    print(f["sha256"] + "  " + name)
' "$T/PAIL-apt-manifest.json" > "$T.sha256"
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

## 5. Renewing, upgrading, removing

- **Keyring bundle.** The agent fetches a newer bundle from the Issuer every 300 seconds by default and the gate
  takes it up without a restart. When the agent does not fetch bundles, put one in place with `pail-setup bundle`.
- **Certificates.** Certificates are renewed by hand: the operator makes a new configuration folder and you run
  `pail-setup install` with it again.
- **Upgrade.** Copy the new bundle and the release key, run the check block of section 3 again, then install the two
  host packages; the ROS packages of the same version come with them and the services restart.
- **Remove.** `pail-setup remove --yes` stops the services in order (gate, bridge, agent), disables `pail.target`
  and deletes `/etc/pail` and `/var/lib/pail`. Purging the two host packages also removes `/etc/pail`,
  `/var/lib/pail` and a left `/etc/pail.staging`.

```text
sudo pail-setup bundle keyring_bundle.json
sudo apt-get update && sudo apt-get install pail-robot pail-robot-agent
sudo pail-setup remove --yes
sudo apt-get purge pail-robot pail-robot-agent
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
- If the same configuration is installed on two robots, the robots cannot tell. Only the Issuer side shows it.
- The guide assumes the ROS 2 apt repository and time synchronisation described in section 2.
