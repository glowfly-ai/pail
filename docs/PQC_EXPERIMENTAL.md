# Dual signature: Ed25519 and ML-DSA-65 (experimental)

> 한국어판: [`PQC_EXPERIMENTAL.ko.md`](PQC_EXPERIMENTAL.ko.md)

A permit of PAIL is a signed message. Every release signs it with Ed25519. This release can sign it a second time
with ML-DSA-65, a post-quantum signature scheme, and a gate built on Ubuntu 26.04 checks both signatures. One wrong
signature is enough to refuse.

This is an experimental feature. It shows the mechanism working from the Issuer to the gate, in the development
profile. It is not ready for production use: "Limits" below says what is missing. Its formats can change in a later
release.

## What each part does in this release

| Part | What it does |
|---|---|
| Gate built on Ubuntu 26.04 with ROS 2 Lyrical | When its trust bundle carries dual-signature keys, it checks both signatures of the trust bundle and of a permit, and refuses when either one is wrong. In the development profile it also takes a trust bundle with Ed25519 keys only, as the other gates do. In a production profile it starts only with a dual-signature trust bundle and the ML-DSA-65 root key. |
| Gate built on Ubuntu 22.04 (ROS 2 Humble) or Ubuntu 24.04 (ROS 2 Jazzy) | It checks Ed25519 only, as before. It refuses a trust bundle with dual-signature keys. |
| Evaluation Issuer | In the development profile it signs the permits of a robot twice when the registry entry of that robot says `signature_profile: dual`. It signs with keys kept in local files. A production profile refuses a dual signature made with a local key. |
| Robot agent | It passes the permit and the trust bundle on unchanged. A dual-signed permit is about 4 KB (measured: 4,201 bytes; a permit of the same plan signed with Ed25519 only: 577 bytes). A trust bundle may be up to 1 MiB. |
| Connection between gate and robot agent, inside the robot | The gRPC of Ubuntu 26.04 offers a P-256 key exchange. That is not post-quantum. |
| Connection between robot agent and Issuer | It prefers the hybrid post-quantum key exchange X25519MLKEM768. In a production profile the robot agent accepts no other key exchange on this connection. |

## Where it runs

- The gate for Ubuntu 26.04 is an optional image archive of the Linux ARM64 delivery:
  `PAIL-Core-Gate-Lyrical-<release>-linux-arm64-image.tar`. The bundle README says how to load it.
- The same packages build from source on Ubuntu 26.04: [BUILD_FROM_SOURCE.md](BUILD_FROM_SOURCE.md).
- The example [examples/pqc](../examples/pqc/README.md) runs the whole path on one computer, in the development
  profile. No robot moves.

This release was not run with ROS 2 Lyrical on a simulator or on a real robot. It has no ROS 2 Lyrical image for
Linux amd64 and no Debian packages for ROS 2 Lyrical. The TurtleBot3 and Isaac Sim evaluations of the bundles use the
Humble and Jazzy gates, which check Ed25519.

## A fleet with more than one Ubuntu

`pail-keyring-sign sign --both` writes one list of public keys in two forms: the form signed with Ed25519, and the
form that also carries the ML-DSA-65 root signature. Give the first form to the gates of Ubuntu 22.04 and 24.04 and
the second form to the gate of Ubuntu 26.04.

A robot whose gate has the second form needs `signature_profile: dual` in a robot registry of `version: 2`: that gate
refuses a permit signed with Ed25519 only (`ERR_TAMPERED`). Give `signature_profile: dual` to no other robot. One
Issuer serves both kinds of robot at the same time.

In the development profile, a gate of Ubuntu 22.04 that is given the second form refuses it (`ERR_BUNDLE_SCHEMA`) and
blocks the plans it is given (`ERR_TRUST_UNAVAILABLE`). In a production profile a gate does not start with a trust
bundle it refuses.

## An Ed25519-only gate on Ubuntu 26.04

The gate image of Ubuntu 26.04 is built with the dual signature on, and in a production profile it does not start
without a dual-signature trust bundle (`PAIL PREFLIGHT FAIL: S21`). To run a gate on Ubuntu 26.04 in a production
profile with Ed25519 signatures, build it yourself with the dual signature off, from the root of this repository:

```bash
docker buildx build --load -f docker/Dockerfile.gate \
  --build-arg PAIL_ROS_BASE=<the lyrical entry of BASE_IMAGES> \
  --build-arg PAIL_ROS_RUNTIME_BASE=<the lyrical entry of RUNTIME_BASE_IMAGES> \
  --build-arg PAIL_GATE_DUAL=OFF -t <your tag> .
```

The two base images are pinned in `examples/common/ros_distro.py`. `PAIL_GATE_DUAL` takes `auto` (the default: on
for ROS 2 Lyrical, off for the others), `ON` or `OFF`; any other value stops the build. A gate built with
`PAIL_GATE_DUAL=OFF`:

- checks Ed25519 signatures only, like the gates of Ubuntu 22.04 and 24.04;
- starts in a production profile with an Ed25519 trust bundle once its version floor is written
  (`pail-keyring-sign init-floor`, see `docs/TRUST_OPERATIONS.md`); without the floor it refuses to start
  (`PAIL PREFLIGHT FAIL: S20 ERR_BUNDLE_STATE:missing`), as every gate in a production profile does;
- refuses a dual-signature trust bundle and does not start with it (`PAIL PREFLIGHT FAIL: S20 ERR_BUNDLE_SCHEMA`);

The release does not ship this build as an image. It was started in a production profile with an Ed25519 trust
bundle and permitted a plan, in a container on an ARM64 host; it was not run on a robot.

## Limits

- **Production.** This release cannot make a dual-signed permit in a production profile: the Issuer refuses a dual
  signature made with a local key, and there is no key custody for production (HSM or KMS) and no procedure to replace
  the dual-signature keys. The gate image of Ubuntu 26.04 does not start in a production profile without a
  dual-signature trust bundle. So the gate of Ubuntu 26.04 of this release is for the development profile: for trying
  the feature and for integration work. For Ubuntu 26.04 in a production profile, build the Ed25519-only gate (above).
- **Renewal tools.** The Python tools that renew a trust bundle (`examples/common/trust_admin.py`,
  `trust_observation.py`, `trust_transaction.py`) take a bundle of at most 32,768 bytes. A bundle with eight
  dual-signature keys is larger. They are not a renewal path for dual-signature bundles in this release.
- **Inside the robot.** The connection between gate and robot agent is not post-quantum.
- **Formats.** The dual-signature envelope of a permit and the trust bundle with dual-signature keys are not frozen.
- **The example.** It shows that a trust bundle is refused when either of its two root signatures is changed. It does
  not show the refusal of a changed permit signature. The tests of the gate cover that refusal.
