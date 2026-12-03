# Isaac Sim image derivation for the v4 profile

PAIL does not distribute any NVIDIA Isaac Sim image or asset. The v4 profile
requires an immutable local image ID that you build yourself in two steps from
the pinned upstream digest, after reading and accepting the SDK EULA.

## Pinned upstream (measured)

| Reference | Digest |
|---|---|
| `nvcr.io/nvidia/isaac-sim` 6.0.1 multi-arch index | `sha256:783444c706538aa76cf5126e911ddc5e618779e6105305ad4af4260362a30aa9` |
| linux/amd64 manifest (**pull this one**) | `sha256:b1c542b2ecc549b3d1ebb78c25664aa3bacba1709e6ad8e0a68e09426d57dedb` |
| image config | `sha256:2d4ebfef053f740b634e30723e38ed736255f677553425ef35552437d74c3b21` |

```sh
docker login nvcr.io     # user: $oauthtoken — password: your NGC API key at the masked prompt (never in a file or a shell history line)
docker pull nvcr.io/nvidia/isaac-sim@sha256:b1c542b2ecc549b3d1ebb78c25664aa3bacba1709e6ad8e0a68e09426d57dedb
```

## Two steps

1. `Dockerfile.sdk-readable` — makes `/isaac-sim` readable by the isolated
   endpoint UID (top-level directory mode only) and labels the image with the
   base reference (`org.pail.isaac.base`).
2. `Dockerfile.sdk-security` — overlays the security-capable Fast DDS, the two
   `rmw_fastrtps` libraries and `libtracetools` from the PAIL ROS gate image of
   the same release and architecture, with their package notices under
   `/opt/pail-ros-security-notices/`, and labels the overlay source.

```sh
cd examples/nvidia/sim/sdk
docker build --build-arg ISAAC_BASE=nvcr.io/nvidia/isaac-sim@sha256:b1c542b2ecc549b3d1ebb78c25664aa3bacba1709e6ad8e0a68e09426d57dedb \
             -t pail/isaac-sim:6.0.1-readable -f Dockerfile.sdk-readable .
docker build --build-arg PAIL_GATE_IMAGE=pail/core-tb3-gate:<release>-amd64 --build-arg ISAAC_READABLE=pail/isaac-sim:6.0.1-readable \
             -t pail/isaac-sim:6.0.1-security-candidate -f Dockerfile.sdk-security .
docker image inspect pail/isaac-sim:6.0.1-security-candidate --format '{{.Id}} {{json .Config.Labels}}'
```

Record both image IDs with your evidence. The images measured for an
earlier pre-release matrix (`8217a328…` readable, `0825f6ee…` security-candidate)
were built before the provenance labels existed, so IDs built from these files
differ from them by the label layer only; the overlaid bytes are identical (an
independent rebuild against that pre-release gate reproduced `0825f6ee…`).

## Isaac Sim 6.2.0 with ROS 2 Jazzy

The same two steps, with the 6.2.0 base and the Jazzy gate image of the same release. The Linux amd64 delivery
carries that image in one optional archive, `PAIL-Core-Gate-Jazzy-<release>-linux-amd64-image.tar`, which is a separate
download and is not inside the offline bundle. Put it beside the other image archives and run `evaluation.py load`
(the bundle README, section 2); the image is then present as `pail/core-tb3-gate:<release>-jazzy-amd64`. It is the
gate recipe `docker/Dockerfile.gate` built on the Jazzy base that `examples/common/ros_distro.py` pins by digest.

The Jazzy gate image is for this Isaac Sim rig only: the TurtleBot3 rigs use the Humble gate image. The
6.2.0 base is pinned by the digest of its linux/amd64 manifest:

```sh
cd examples/nvidia/sim/sdk
docker build --build-arg ISAAC_BASE=nvcr.io/nvidia/isaac-sim@sha256:bcb96e0b87c28ad446a2a6a2f0fdb7d82b9867f18b96a94c796912c61f07337f \
             -t pail/isaac-sim:6.2.0-readable -f Dockerfile.sdk-readable .
docker build --build-arg PAIL_GATE_IMAGE=pail/core-tb3-gate:<release>-jazzy-amd64 --build-arg ISAAC_READABLE=pail/isaac-sim:6.2.0-readable \
             -t pail/isaac-sim:6.2.0-security-candidate -f Dockerfile.sdk-security-jazzy .
```

Isaac Sim 6.2.0 carries its own internal ROS 2 Jazzy (Fast DDS 2.14.6), again built without DDS security, so
the overlay is still needed. On Jazzy it copies five more libraries than on Humble (LTTng-UST and its two
companion libraries, libnuma, libtinyxml2): the Jazzy rmw links them and the SDK image does not carry them.
Their notices are copied beside the others. The SDK reports itself as `6.2.0`; the build string inside the
image is a release-candidate string (`6.2.0-rc.14+release…`) although the tag is `6.2.0`.

## Terms and limits

The overlaid ROS 2 libraries (Fast DDS, the two `rmw_fastrtps` libraries and
`tracetools`, of Humble or of Jazzy as the recipe names) are under the
Apache-2.0 license. The Jazzy recipe also copies LTTng-UST, libnuma and
TinyXML-2, which are not ROS 2 components and carry their own terms. The
`package.xml` or `copyright` file of every copied library is in
`/opt/pail-ros-security-notices` of the derived image; read those for the
terms. The rest of the image remains under NVIDIA's terms. The Humble recipe
was measured on Isaac Sim 6.0.1 amd64 and the Jazzy recipe on Isaac Sim 6.2.0
amd64, each on one host; neither is an NVIDIA-supported or certified image and
each must be rebuilt and re-probed for any other SDK version. The endpoint refuses to start when
`ROS_SECURITY_STRATEGY` is not `Enforce`, when the RMW is not
`rmw_fastrtps_cpp`, or when any of the overlaid libraries is missing. There is
no non-secure fallback.

Image IDs look different between Docker storage drivers: with the containerd
image store (Docker Desktop) `docker images` shows the manifest-derived ID
recorded in `images.lock.json`; with overlay2 (most Linux servers) it shows the
config hash. `evaluation.py load` and the lock check compare the right one for
your store; do not compare them by eye.
