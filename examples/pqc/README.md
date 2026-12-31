# Try the dual signature (experimental)

This example lets you see the experimental dual signature of PAIL work on your own computer: a permit signed twice,
with Ed25519 and with ML-DSA-65 (a post-quantum signature scheme), and a gate that checks both signatures.

No robot moves. There are three stand-in programs: two make the inputs, and one receives the gate's output and throws it
away. The gate refuses every command while no program receives its output (`ERR_OUTPUT_UNHEARD`).

## What you need

- The evaluation bundle of this release for Linux ARM64, extracted, with its images loaded (`python3 evaluation.py load`).
- The optional image archive `PAIL-Core-Gate-Lyrical-<release>-linux-arm64-image.tar`, fetched beside the bundle and
  loaded with `python3 evaluation.py load --images-dir <folder>`. It holds the gate built on Ubuntu 26.04 with ROS 2
  Lyrical. The dual signature is checked on the robot side only by this gate: the gates of Ubuntu 22.04 and 24.04 check
  Ed25519 only.
- Docker with Compose, and Python 3. Nothing is downloaded (an image that is not loaded stops the run) and no port is
  published.

## Run it

```bash
python3 pail-core/examples/pqc/run.py
```

One run takes about a minute. It prints one line for each step and ends with `PQC_EXAMPLE: PASS` or
`PQC_EXAMPLE: FAIL` and the reason.

When Docker cannot start the containers (no free network range, a missing image), the last line is
`PQC_EXAMPLE: BLOCKED` with the cause and what to do, and the run ends with exit code 3. That is not a verdict on the
dual signature: the run could not be made.

## What a run does

1. It makes the keys of this run in a new temporary folder: a root key pair of each kind, and the ML-DSA-65 key of the
   Issuer. The tool is `pail-keyring-sign` of the Issuer image, run without a network. It signs the list of public keys
   twice. The result is the trust bundle: one payload with an Ed25519 root signature and an ML-DSA-65 root signature.
2. It starts the evaluation Issuer in the development profile, the robot agent and the gate node.
3. It submits one plan. The Issuer signs the permit with both keys; its log names the two signers (`ed25519` and
   `ml-dsa-65`). The gate checks both signatures and reports `PERMIT`. The run then reads the Issuer's record of
   that permit and prints what its dual-signature envelope says (the `PERMIT` line). It reads the key names and the
   lengths of the two signatures; it does not verify them. The gate does that.
4. It gives the gate a copy of the trust bundle in which one character of the Ed25519 root signature is changed. The
   gate refuses the bundle with `ERR_BUNDLE_SIG` and permits nothing. Then it does the same with one character of the
   ML-DSA-65 root signature: the gate refuses the bundle with `ERR_BUNDLE_PQ_SIG`. With the signed bundle back, the
   gate permits a plan again.
5. It removes the containers, the network and the folder with the keys. It does this also when a step failed, and it
   prints what is left (`CLEANUP`, all zero).

So step 4 shows the meaning of a dual signature on the two root signatures of the trust bundle: each signature is
checked on its own, and one wrong signature is enough to refuse.

## Limits

This is an experimental feature. Its formats can change in a later release.

- Robot side: the dual signature is checked by a gate built on Ubuntu 26.04 with ROS 2 Lyrical only. In a production
  profile that gate starts only with a dual-signature trust bundle and the ML-DSA-65 root key.
- Issuer side: the Issuer signs with keys kept in local files, which it does in the development profile only.
  A production profile refuses a dual signature made with a local key. So this release has no dual signature in a
  production profile: the example and the gate of Ubuntu 26.04 are for the development profile.
- There is no key custody for production (HSM or KMS) in this release, and no procedure to replace the keys.
- The connection inside the robot, between the gate and the robot agent, uses a P-256 key exchange, which is not
  post-quantum. The connection from the robot agent to the Issuer uses a hybrid post-quantum key exchange.
- This example does not show the refusal of a changed permit signature. It has no checker that gives a changed permit
  to the gate. The tests of the gate cover that refusal.
- The example was run with the two images of this release on Linux ARM64. It was not run with a simulator or with a
  real robot.

## Options

`--logs <folder>` copies the logs of the containers to a folder before they are removed. `--issuer-image` and
`--gate-image` name the two images yourself instead of reading them from the bundle. `--work <folder>` names the folder
for the keys of the run; it must not exist yet, and it is removed at the end.
