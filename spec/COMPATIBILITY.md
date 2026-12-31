# First-release compatibility and retained evidence

한국어: [COMPATIBILITY.ko.md](COMPATIBILITY.ko.md).
The supported default is one release's issuer, robot agent, gate, SDK, tools and
example configuration together. This is a deployment boundary, not a claim of
universal wire negotiation or compatibility with every previous build.

## Check the delivered bundle before running it

Use the release's documented `scripts/verify_release.py` command in
[RELEASE.md](../RELEASE.md), with the intended `--expected-release` and the trusted
manifest. The existing checker compares identity, archive/file hashes and bundle
boundaries. A missing manifest or mismatched file is not a successful check.
It checks the delivered bytes, **not** the provenance of arbitrary already-running
processes. Pin image digests/build evidence as described by the example runner;
do not substitute another executable with the same filename and call it tested.
The verifiers need no installed cryptography on a supported host: the Core source
carries `cloud/cmd/pail_verify` (standard library only, used by `verify_release.py`
through `go run`) and every evaluation bundle ships it built as
`native/pail_verify-<host>`, checked against the lock before use. A verification PASS
leaves a receipt outside the delivery; the evaluation launcher's `load` and run actions
print a `VERIFICATION:` line from it and record it in `platform.json` — reported by
default, refused only with `--require-verified`.

| Contract | Policy |
|---|---|
| Gate ABI / signed token schema | Existing declared ABI/schema checks remain. This change does not add new token fields or weaken unknown required-authority checks |
| TOKEN_ISSUED / GATE_DECISION journal v10 | Requires the v10 completion reader/restorer; see [COMPLETION_JOURNAL.md](COMPLETION_JOURNAL.md) |
| Future issuance/completion semantic version | New operational reader refuses; it cannot safely guess |
| Legacy skill-based issuance without completion rule | Operational replay refuses with `LEGACY_COMPLETION_AMBIGUOUS`; stored bytes remain readable for integrity verification |
| Pre-skill legacy operational records | Existing fixed legacy interpretation is retained where identifiable; this is not acceptance of all historical skill configurations |
| Legacy completion in observation reports | Acceptance is unknown. Do not label the report as confirmed completion |
| New journal with old runtime/tool | Unsupported. Old binaries may ignore new fields; documentation cannot retrofit their checks |
| Mixed arbitrary component versions | Not the supported first-release path. Use an explicitly tested combination or report unverified compatibility |

## Preserve evidence; do not silently resume ambiguous state

Keep original tokens, segments, trust roots and required verification inputs.
Integrity verification and operational replay answer different questions.
A readable, intact legacy journal can still lack enough information to resume a
robot's active authority safely. Do not rewrite signed segments, manufacture
acceptance fields or bypass replay guards to make it start.

The default migration is a planned transition: account for/retire existing robot
permissions, preserve the original evidence, then initialize a fresh evaluation
state and submit new plans. Never delete active state while robots are running.
A generic in-place migration or rolling downgrade is not supplied by this change.
Where replay cannot establish the needed state, resolve the migration explicitly.

## Subsequent versions

Version external meaning, not just JSON shape. Distinguish optional application
metadata from mandatory authority conditions. Publish supported combinations,
changed fields/behavior and migration instructions. Internal implementation can
change without forcing OEM rewrites when those external contracts remain stable.

Changed external contracts in this line (additive, declared in `spec/vectors/contract/ros_msgs.vec`):

- `pail_msgs/GateState` carries four fields after `effective_mode`: `detail` (the refusal's
  detail string), `step_deadline_elapsed_ms` (the active step's deadline on the gate's elapsed
  clock), `step_clock_id` (that clock's identity) and `completed_token_id` (the token a
  completing PERMIT consumed). Subscribers that read the first seven fields by name are
  unaffected; a subscriber that froze the message by field count must take eleven.
- Reason registry: `ERR_BUNDLE_CLOCK`, `ERR_BUNDLE_LIFETIME` and `ERR_BUNDLE_POLICY` (start-up
  refusals of the keyring-bundle loader, local plane, never on the wire) are registered with
  values 0x8B–0x8D; before this release the gate issued them without an entry.
- Reason registry: `ERR_DUAL_UNAVAILABLE` (0x45, burst plane; a gate built without dual-signature
  support that is configured to require dual signatures refuses every token) and `ERR_DUAL_CONFIG`
  (0x8E, local plane; the dual-signature trust file is empty, missing or malformed, keyring load
  refused, never on the wire) are registered. A gate whose load was refused keeps running and
  refuses every token until it is restarted with a valid file.
- Reason registry: `ERR_TRUST_UNAVAILABLE` (0x46, burst plane; the gate holds no trusted key
  because its key list was refused at load, so it reports this instead of an unknown key id),
  and three refusals of the loader of a key bundle with two root signatures, local plane, never
  on the wire: `ERR_BUNDLE_PQ_SIG` (0x8F, the ML-DSA-65 root signature did not verify),
  `ERR_BUNDLE_PQ_ROOT` (0x90, the ML-DSA-65 root public key could not be read) and
  `ERR_BUNDLE_POLICY_GENERATION` (0x91, the policy generation is missing or invalid). Entries
  are added only; no earlier value changes.
- Reason registry and gate behaviour: `ERR_OUTPUT_UNHEARD` (0x1B, burst plane) is registered. A gate refuses a
  drive command with this reason while no program is subscribed to its output `/safe_cmd_vel`: no permit is looked
  up and no step starts. Before this change the gate judged such a command as usual, and a permit could be spent on
  an output nobody received. A permit that is being let through when the last subscriber goes away is stopped with
  a stop record of this reason (detail `stop:output_unheard`). A test that sends commands to a gate alone must add
  a subscriber of `/safe_cmd_vel` to see a permit. A gate whose policy says `gate_mode: observe` is not under this
  rule: in that arrangement nothing subscribes its output by design, and it judges and records every command.
  Entries are added only; no earlier value changes.
- Gate and bridge, links they need: a gate or bridge that misses a link it needs for 90 s after its start (45 s
  once its links were complete) leaves with exit status 75 so that the service manager starts it again, at most
  three times in a row; `PAIL_LINK_GUARD=off` turns this off. With `gate_mode: observe` the bridge is not one of the
  gate's links. Exit status 78 still means a wrong configuration
  and no restart. The rules and the settings are in [docs/INSTALL_APT.md](../docs/INSTALL_APT.md).
- Switching a robot between enforce and observe: the motion bridge reads the policy file before it joins the ROS
  network, and when the policy says `gate_mode: observe` it prints `PAIL_BRIDGE_STAND_DOWN` and leaves with exit
  status 0; it is not started again. Before this change a bridge started beside an observe gate and held a chain the
  gate never fed. `pail-setup install` refuses a policy that says `gate_mode: observe` unless `--accept-observe` is
  given (SC-15), and refuses an enforce policy when an enclave other than the gate's may subscribe `/cmd_vel` unless
  `--allow-command-reader` names it (SC-16); a configuration folder that installed before can be refused now.
  A policy file that two YAML readers could read differently (a second document, a bare carriage return, U+0085,
  U+2028, U+2029) is refused too (SC-15). `pail-setup status` and `check` print `THIS ROBOT DOES NOT GATE COMMANDS`
  first on an observe robot, and `check` expects the bridge to have stood down there. The gate's `PAIL_GATE_IO` line
  ends with a new field, `cmd_subscribers`; `check` fails its line CK-3 on an enforce robot when that number is above
  one and no reader was allowed at installation, and when the gate's own `gate_mode=` line differs from the installed
  policy. `/etc/pail/bridge.env` carries `PAIL_POLICY_FILE`, and `/etc/pail/gate.env` a comment line with the names
  given to `--allow-command-reader`. The gate's status
  lists the subscribers of the command topic under `cmd_readers`; the declaration of `core_readiness.py` takes
  `arrangement` (`chain` or `tap`) and `command_readers`, needs `node` in the gate's component, and a declaration
  written for an earlier release is answered `GATE_NODE_UNDECLARED` until that field is added. The steps are in
  [docs/INSTALL_APT.md](../docs/INSTALL_APT.md).
- Signatures a gate checks, by the Ubuntu it is built on (the dual signature is experimental): a gate
  built on Ubuntu 22.04 or 24.04 checks Ed25519 only and refuses a key bundle with two root
  signatures; a gate built on Ubuntu 26.04 checks both signatures when the bundle carries dual-signature
  keys, takes an Ed25519 key bundle in the development profile, and in a production profile starts only
  with a key bundle with two root signatures and the ML-DSA-65 root key. The boundary and the limits are in
  [docs/PQC_EXPERIMENTAL.md](../docs/PQC_EXPERIMENTAL.md).

## Stateful issuer entry point

The operational replay checks described here are wired into `pail_cloud` with
replay enabled. The legacy combined `pail_services` entry point does not invoke
that restoration path and is not a supported substitute for continuing an
existing authority store. Fresh-state legacy demonstrations are a different
scope. Do not disable replay to bypass an ambiguous-journal refusal.
