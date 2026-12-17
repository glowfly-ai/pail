# Changes

## 0.2.10

Changes since 0.2.8. No release carried the number 0.2.9: the changes prepared under it are part of this release.
For a permit signed with Ed25519, the token format, the wire messages to the Issuer and the
gate's decisions are unchanged. The experimental dual signature adds a format of its own (see below).

### Building the ROS 2 packages from source

- The robot-side packages build in a plain colcon workspace with `rosdep install --from-paths src --ignore-src -y`
  and `colcon build`. Before this release the gate package reached the decision library and the `.proto` files through
  relative paths that exist only in the maintainers' checkout, and the public layout stopped at configure time.
  The guide is `docs/BUILD_FROM_SOURCE.md` (Korean: `docs/BUILD_FROM_SOURCE.ko.md`). Checked in clean
  `ros:humble-ros-base` and `ros:jazzy-ros-base` containers on an ARM64 host (Jazzy, whose pinned base image is
  linux/amd64, under emulation). Ubuntu 26.04 with ROS 2 Lyrical: see below.
- Two new packages carry what the gate used to reach by path: `pail_proto` (`sdk/proto`, the interface
  definitions) and `pail_gate` (`libpail_gate`, the decision library). `libpail_gate` still builds alone with
  CMake, without ROS, as before.
- The gate node links the decision library instead of compiling the library's sources a second time. The decision
  code is compiled once and the same objects go into the shared library and into the node. The tests are the same
  tests: the 52 that ran in the gate package now run as 23 in `pail_gate` and 29 in `pail_pep_gate`.
- Binaries built from source are outside what a release signs and verifies. A release signs and tests its images.
- The guide shows one start of the built node in the development profile (`PAIL_PROFILE=dev`, a declared plaintext
  control channel, token mode `notoken`, a policy file, no keys). In that state the gate blocks every drive command
  with `ERR_NO_TOKEN`. This start exists since 0.2.8 and is not changed; the guide only describes it.
- Starting the gate is unchanged: without keys and a policy it refuses to start. There is no new option and no
  default key.

### Robot packages and `pail-setup`

- New, and its layout can still change in a later release: the robot-side components as Debian packages for Ubuntu
  22.04 (Humble) and 24.04 (Jazzy):
  `pail-robot`, `pail-robot-agent` and the ROS packages `ros-<distro>-pail-*`, with systemd units, the setup command
  `pail-setup` and an offline repository bundle per architecture. `docs/INSTALL_APT.md` (Korean: `docs/INSTALL_APT.ko.md`) installs them
  and checks the bundle with the release key on the robot. No online apt repository is provided in this release.
- The robot agent exits with 78 instead of 1 when its configuration is missing or unreadable (a certificate, a key,
  the registry or a numeric setting), so that systemd does not restart it. A port in use and other runtime failures
  still exit with 1. The new setting `PAIL_NORTHBOUND_ADDR` sets the agent's listen address (empty: all interfaces,
  as before).
- The gate and the motion bridge start scripts exit with 78 instead of 1 when `ROS_DISTRO` is not set.
- The start-up check of the gate and of the motion bridge reads the two freshness values of the policy with a small
  program of the gate package, `policy_freshness`, which reads them as the gate node does. It replaces a Python
  snippet. The gate package has one more test for it: `pail_pep_gate` now runs 30 tests, and a source build of all
  packages runs 64.
- The gate and the motion bridge start scripts pass `--disable-external-lib-logs` to the node. The nodes log to
  the console (the journal under systemd, the container log under Docker) and no longer write log files under
  `$HOME/.ros/log`. Under systemd the units allow writes only to the keyring state folder, and the file logger
  aborted the node when it could not create that folder.
- `pail-setup dev` writes the same DDS transport setting as a production install:
  `FASTRTPS_DEFAULT_PROFILES_FILE=/usr/share/pail/fastdds_loopback.xml` (UDP on 127.0.0.1 only, no shared memory)
  instead of `ROS_LOCALHOST_ONLY=1`. With `ROS_LOCALHOST_ONLY=1` the middleware used shared memory, and nodes of
  other users (for example a drive driver started as another user) saw the gate but exchanged no messages with it.
  Other nodes on the robot use the same `ros.env`.
- The gate checks its wall-clock floor before it creates its ROS participant. When the clock is behind the floor
  (for example a board without a battery clock that started before time synchronisation), the gate now refuses with
  exit 78 and `ERR_CLOCK_DRIFT`. Before, with SROS2 on, the middleware rejected the security certificates as not
  yet valid and the gate aborted and restarted every 5 seconds without a PAIL message.
- `pail-robot-agent.service` starts after `time-sync.target`, like the gate. Started on an unsynchronised clock, the
  agent could not reach the Issuer until the clock was set, and the gate's first configuration seal was not recorded.
- The motion bridge makes the same wall-clock floor check as the gate before it creates its ROS participant, and
  refuses a clock behind the floor with exit 78 and `ERR_CLOCK_DRIFT`. Before, with SROS2 on, the bridge aborted and
  restarted every 5 seconds. `pail-setup install` writes `PAIL_KEYRING_STATE` into `bridge.env` with the gate's value.
  The library installs the check as its own small target, `pail_gate::wall_floor`, without libsodium or protobuf.

### Ubuntu 26.04 with ROS 2 Lyrical

- The robot-side packages build from source on Ubuntu 26.04 with ROS 2 Lyrical, with the same commands as on
  Humble and Jazzy (`docs/BUILD_FROM_SOURCE.md`). Checked in a clean `ros:lyrical-ros-base` container, natively on
  an ARM64 host: the build, each package alone, the guide as one shell, and the tests.
- The Linux ARM64 delivery has one optional image archive, `PAIL-Core-Gate-Lyrical-0.2.10-linux-arm64-image.tar`: the gate
  image built on Ubuntu 26.04 with ROS 2 Lyrical. It is a separate download, verified and loaded like the other
  image archives. The evaluations of the bundle do not need it. The tests of the decision library, the gate and the
  bridge run inside it, as they do inside the Humble gate image.
- That gate image uses the gRPC of Ubuntu 26.04 for the connection to the robot agent.
- In a production profile that gate starts only with a dual-signature trust bundle and the ML-DSA-65 root key, and
  this release cannot make a dual-signed permit in a production profile (see the next section). The gate of
  Ubuntu 26.04 of this release is therefore for the development profile.
- Not in this release for ROS 2 Lyrical: an image for Linux amd64, Debian packages, a run on a simulator or on a
  real robot.

### Dual signature (experimental)

- A permit can be signed twice: with Ed25519, and with ML-DSA-65, a post-quantum signature scheme. A gate built on
  Ubuntu 26.04 checks both signatures of its trust bundle and of a permit when the bundle carries dual-signature
  keys, and refuses when either one is wrong.
- The gates of Ubuntu 22.04 and 24.04 are unchanged: they check Ed25519 only, and they refuse a trust bundle with
  dual-signature keys.
- The evaluation Issuer makes a dual signature in the development profile, with keys kept in local files, for a
  robot whose registry entry says `signature_profile: dual`. A production profile refuses a dual signature made with a local key.
  This release has no key custody for production (HSM or KMS).
- `pail-keyring-sign` of the Issuer image makes the ML-DSA-65 keys (`gen-root --pq`) and writes one key list in
  both forms (`sign --both`).
- The example `examples/pqc` runs the whole path on one computer, without a robot. The boundary of the feature and
  its limits are in `docs/PQC_EXPERIMENTAL.md`. Its formats can change in a later release.

### Build options that changed

- `PAIL_ENABLE_GRPC` of the gate package is ON by default (it was OFF; the delivered images always built with ON).
  A build with `-DPAIL_ENABLE_GRPC=OFF` still works and is a developer flavour: its token verification refuses
  every token, as before.
- The gate package no longer reads the decision library and the `.proto` files from fixed relative paths. It
  finds `pail_gate` and `pail_proto` by name (`find_package`), so both must be in the workspace or installed.
- Generated protobuf and gRPC code is written under the build directory, not into the source directory.
- `pail_gate` builds its tests only with `-DBUILD_TESTING=ON`. The ROS 2 packages build theirs by default.
- The decision code inside the gate node is now compiled with the library's optimisation level (`-O3`); the node
  used to compile those sources without optimisation when no build type was given. The sanitizer runs
  (undefined behaviour, address, thread) and the boundary rows of the speed limit pass on the optimised code. On the
  maintainers' software rig the median latency a measurement build of the gate adds to a command was not higher
  than that of the 0.2.8 measurement build (two runs each, default lookup mode), and the 13 TurtleBot3 demo
  scenes pass with the new gate image. This was not measured on robot hardware.

### Package manifests

- The six `package.xml` files carry the release identifier as their version and `security@glowfly.ai` as the
  maintainer address (0.2.8 shipped a placeholder address).
- Every dependency a build file looks for is declared in the manifest of its package, so `rosdep` installs it.
- Fixed, a gap present since 0.2.8: after a plain `colcon build`, `ros2 run` and `ros2 pkg` did not find
  `pail_pep_gate`, `pail_motion_bridge` and `pail_msgs` ("Package not found"). Their manifests did not state the
  build type (`ament_cmake`), so colcon did not give them the environment hooks ROS 2 uses to find a package. The
  delivered images were not affected: they install all packages into one prefix, which another package's hook
  already exported. All six manifests now state their build type.

### Images

- The gate images hold the same node executables, entry points and `/etc/pail` files as 0.2.8. The CTest run inside
  the delivered gate image now reports three packages: decision library, gate, bridge.
- The gate image is built without colcon's `--symlink-install`. With the build types stated (see Package
  manifests), that option would have turned the install tree, the two node executables included, into links into
  the build tree. The install tree now holds copies and does not lean on the build tree or the source tree. Against
  the 0.2.8 image no file became a link; 26 paths of `pail_deploy_guard` that were links are files. The SBOM lists
  the same components (by name and version); Syft writes one row per place a Python package is found, so the number
  of rows differs by one. Two builds of the Humble gate image from the same source on one day gave the same
  image ID.
- Beside that, the install tree of the gate image (`/opt/pail_ws/install`) lost 39 paths and gained 59 on Humble
  (39 and 65 on Jazzy). Gone: the `.catkin` marker and the catkin-style hook files `share/<package>/hook/*` of
  `pail_msgs`, `pail_pep_gate` and `pail_motion_bridge` (30 files; the ament environment files of these packages
  were there before and still are), and eight Python package record paths that carried the old manifest version
  `0.1.0` in their directory name (the same records now carry the release version). New: the packages `pail_gate`
  and `pail_proto` (their hook and package files, the CMake package files, the two .proto files, three small test
  fixtures, two generated headers, two static archives). A script that names one of the removed hook files, or
  the `0.1.0` of a record path, has to be updated. Sourcing `setup.bash` of that install tree finds every package
  as before (the in-image CTest, the node lookup and the start checks pass on both distributions). After sourcing,
  one environment variable is no longer set: `ROS_PACKAGE_PATH` (a ROS 1 variable that the removed hooks set; ROS 2
  tools do not read it). `AMENT_PREFIX_PATH`, `CMAKE_PREFIX_PATH`, `COLCON_PREFIX_PATH`, `LD_LIBRARY_PATH`, `PATH`,
  `PKG_CONFIG_PATH` and `PYTHONPATH` are the same as in 0.2.8.
- The Microduck and Viam adapter images carry the same `libpail_gate.so` files as before; the static archives the
  library now installs for C++ adapters are not copied into them.

### Tests

- Three cases of the gate's report-worker tests waited for a count and then read a value that a callback stores
  just after that count is raised (`stop_worker_resends_same_identity_until_confirmed`,
  `stop_worker_survives_a_throwing_provider`, `fatal_worker_retries_until_confirmed`). On a slow or emulated machine
  the read could come first (seen once, under emulation, as `confirmed_after=0` in a stop-worker case). They now
  wait for the value too. The workers are unchanged.

### Upgrading from 0.2.8

- Nothing in a plan, a token, a policy, a compose file or an adapter has to change. The delivered images are used
  as before.
- A setup that read the log files of the gate or of the motion bridge under `$HOME/.ros/log`: the nodes log to the
  console now (the container log under Docker). See "Robot packages and `pail-setup`" above.
- A script that reads paths inside the gate image's install tree (`/opt/pail_ws/install`) may need an update: see
  "Images" above for the paths that are gone. Sourcing `setup.bash` of that install tree works as before.
- A workspace that built the gate package the way the 0.2.8 gate image recipe did: the gate now needs the packages
  `pail_gate` and `pail_proto` beside it, and it builds its token-service client by default. Start from a clean
  workspace: remove the old `build/` and `install/` directories and the generated directory `src/grpc/gen` that an
  earlier build left inside the gate package, then follow `docs/BUILD_FROM_SOURCE.md`.
