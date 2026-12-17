# Building the robot-side packages from source (ROS 2)

The first way to run PAIL is the released container images; the README starts there. This guide is for a ROS 2
developer who wants the robot-side packages in a colcon workspace of their own.

Read these two points before you build:

- **Binaries built this way are outside what a PAIL release signs and verifies.** A release signs and tests its
  images. What you build here is your own binary: check it yourself (for example by building and running the tests
  of the packages, see "Check the result" below) before you rely on it.
- **Without keys and a policy the gate refuses to start.** Building the packages does not change that. There is no
  default key. The one start that works without keys is the development start shown below, and it blocks every
  motion.

## What is built

Six packages, in dependency order. colcon finds the order from the package manifests.

| Package | Directory in this repository | What it is |
|---|---|---|
| `pail_proto` | `sdk/proto` | The interface definitions (`.proto` files), installed for the packages below |
| `pail_gate` | `libpail_gate` | The decision library: a shared library with a C interface, and static archives for C++ |
| `pail_msgs` | `robot/pail_msgs` | ROS 2 message types |
| `pail_deploy_guard` | `robot/pail_deploy_guard` | The start-up check of the deployment |
| `pail_pep_gate` | `robot/pail_pep_gate` | The gate node (`pep_gate_node`) |
| `pail_motion_bridge` | `robot/pail_motion_bridge` | The motion bridge node (`motion_bridge_node`) |

The gate node is built with its gRPC client (the option `PAIL_ENABLE_GRPC` is ON by default).

## What you need

- Ubuntu 22.04 with ROS 2 Humble, Ubuntu 24.04 with ROS 2 Jazzy, or Ubuntu 26.04 with ROS 2 Lyrical. The `ros-base`
  variant is enough.
- `colcon` and `rosdep` (both are in the `ros:humble-ros-base`, `ros:jazzy-ros-base` and `ros:lyrical-ros-base`
  container images, where `rosdep` is already initialised; on a machine where it never was, run `sudo rosdep init`
  once before the commands below).
- This repository inside the `src` directory of a colcon workspace, for example `~/pail_ws/src/pail-core`.

Every other dependency is a package of the distribution and is installed by `rosdep` from the package manifests:
protobuf, gRPC, libsodium, yaml-cpp and the ROS 2 packages the nodes use.

## Build

Run the commands from the workspace root (the directory that holds `src`). They are written for a root shell, as in
the container images above; on a workstation put `sudo` in front of `apt-get`. `ROS_DISTRO` names the ROS 2
distribution of the machine: `humble`, `jazzy` or `lyrical`. The container images above set it; on a machine where it
is not set, run `export ROS_DISTRO=humble` (or `jazzy`, or `lyrical`) first.

```bash
source "/opt/ros/${ROS_DISTRO:?set ROS_DISTRO to humble, jazzy or lyrical}/setup.bash"
apt-get update
rosdep update
rosdep install --from-paths src --ignore-src -y
colcon build
```

The build compiles the gRPC client code and takes several minutes. On a machine with little memory, limit the
parallel compile jobs (for example `MAKEFLAGS=-j2 colcon build --executor sequential`).

On Ubuntu 26.04 (ROS 2 Lyrical) the decision library is built with dual-signature verification (Ed25519 and
ML-DSA-65), which is experimental. It needs the OpenSSL 3.5 development files of that Ubuntu (`libssl-dev`). The
package manifest names it for Lyrical, so `rosdep` asks for it; the `ros:lyrical-ros-base` image already has it. On
Ubuntu 22.04 and 24.04 the library verifies Ed25519 signatures only. The build takes this choice from `ROS_DISTRO`
when it is configured, so build in a shell that has sourced the ROS 2 setup file, as the commands above do. A gate
built with dual-signature verification starts in a production profile only with a dual-signature trust bundle and the
ML-DSA-65 root key; in this release that makes it a gate for the development profile
([PQC_EXPERIMENTAL.md](PQC_EXPERIMENTAL.md)).

## Check the result

```bash
source install/setup.bash
ros2 pkg executables pail_pep_gate
ros2 pkg executables pail_motion_bridge
```

The two commands print `pail_pep_gate pep_gate_node` and `pail_motion_bridge motion_bridge_node`.

To run the tests of the packages, build with `colcon build --cmake-args -DBUILD_TESTING=ON` and then run
`colcon test`. The decision library builds its tests only when asked; the ROS 2 packages build theirs by default.

## Start the gate once (development profile)

This start shows that the node you built runs. It is not a working deployment: no token is ever issued, so the gate
blocks every motion.

Started without any setting, the gate refuses to start: the default profile is `production`, and the ROS 2 security
settings it asks for are missing. Run the command below from the workspace root, in the shell where you sourced
`install/setup.bash`, and stop it with Ctrl-C. It assumes the repository is at `src/pail-core`.

~~~bash
PAIL_PROFILE=dev PAIL_GRPC_TLS=off PAIL_GRPC_INSECURE_ACK=i-accept-plaintext \
  ros2 run pail_pep_gate pep_gate_node --ros-args -p policy_file:=src/pail-core/config/policy.yaml
~~~

- `PAIL_PROFILE=dev` is the development profile. The missing ROS 2 security settings are reported as a warning
  (`INSECURE ... NOT FOR PRODUCTION`) and do not stop the start. Do not use this profile on a robot.
- `PAIL_GRPC_TLS=off` together with `PAIL_GRPC_INSECURE_ACK=i-accept-plaintext` declares a plaintext gRPC control
  channel. Without a declared transport the gate refuses to start, in the development profile too.
- `policy_file` names the reference policy of this repository. Without a policy file the gate refuses to start.

This start still needs a policy file and a declared transport. The only thing it lacks is the keys.

The node reports `token_provider_mode=notoken: no token is ever issued, so every motion is blocked (ERR_NO_TOKEN)`
and then writes one `PAIL_GATE_IO` line per second until you stop it. Measured in this state: for every drive command
on `/cmd_vel` the gate publishes the state `BLOCK` with the reason `ERR_NO_TOKEN` on `/pail/gate_state`, and it
publishes nothing on `/safe_cmd_vel`.

## What this guide does not cover

- A gate that permits motion. It needs keys (the Issuer's public keys as a signed trust bundle), a policy and a
  token service; the configuration reference (`CONFIG.md`) lists the settings, and the TurtleBot3 example of this
  repository shows a complete set.
- Debian packages. The robot-side components are also released as Debian packages in an offline repository bundle;
  [INSTALL_APT.md](INSTALL_APT.md) installs them.
