# submit_plan (Go)

This command submits an ActionPlan to a running `pail-services` gRPC server.

## Generate protos
```bash
cd PAIL/services/pail_services_go
make proto
```

## Run
```bash
go run ./cmd/submit_plan --addr 127.0.0.1:50051 --robot robot-1 --plan demo --target 880123
```

The command logs one status line to standard error:
`status=… chain_id=… rejected=… tokens=… token_id=…` (`token_id` is the first step's token).

## JSON output

`-json` also prints the answer as one JSON document on standard output. The log lines stay on standard error, so the
document can be piped to a planner or to `jq`.

```bash
go run ./cmd/submit_plan -addr 127.0.0.1:50051 -robot robot-1 -plan demo -steps 3 -duration 60 -json
```

| Key | Meaning |
|---|---|
| `schema` | `pail.submit_plan.v1`. |
| `plan_id`, `robot_id` | What was submitted. |
| `operation_outcome` | `AUTHORIZED`, `REJECTED`, `HISTORICAL_ONLY` or `UNKNOWN`: the checked operation receipt. It is an authorization receipt, not physical execution. |
| `status` | `ACCEPTED` or `REJECTED`. |
| `chain_id` | The plan's token chain; empty when rejected. |
| `rejected_reason` | The human-readable reason of a rejection. Do not branch on it. |
| `denial` | `null` when the plan was accepted. For a rejection, the whole denial record: `reason_code`, `reason_value`, `disposition` (`PERMANENT`, `CONDITIONAL`, `TRANSIENT`), `retry_after_ms` (a floor, not a suggested interval), `retry_forbidden`, `severity`, `observed_epoch`, `epoch_ephemeral`, `detail`, `origin_reason_code` and `exceeded` (one row per exceeded bound: `name`, `requested`, `max`). Branch on `disposition`; `cmd/fms_denial_example` shows how. |
| `tokens` | One entry per step, in order: `step_id`, `sequence_index`, `token_id`, `chain_id`, `schema_version`, `action_type`, `skill`, `slot`, `target_object_id`, the validity window `issued_at_unix_ms` / `not_before_unix_ms` / `not_after_unix_ms`, the limits `max_linear_speed_mps`, `max_angular_speed_rps`, `max_duration_sec`, the named bounds `guardrails` (`name` with `max` and/or `min`), and `key_id_hex` (the key id sent beside the signed bytes; it is not inside them). |
| `token_source` | Where the token values come from. |

The token values are read from the bytes the issuer signed (`action_token_bytes`). They are the limits the gate
enforces for that step; a value in a policy file can differ (a zone can lower a limit). This command holds no keyring
and does not verify the signature: the gate does. If a step of the answer has no readable signed bytes, the command
ends with `SIGNED_TOKEN_BYTES_INVALID` and prints no document.

A number that JSON cannot carry (NaN or an infinity in a denial's `requested` or `max`) is written as a string:
`"NaN"`, `"+Inf"`, `"-Inf"`. `retry_after_ms` and `observed_epoch` are 64-bit integers written as JSON numbers; a reader
that stores numbers as doubles keeps them exactly up to 2^53. The top-level `plan_id` and `robot_id` are those of the
request this command sent.
