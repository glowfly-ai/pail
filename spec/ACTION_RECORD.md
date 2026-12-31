# What the robot was observed to do (action record, v2)

The robot side of PAIL can record what was observed on a robot **while a permit was live**. A small program of its own,
the action observer, reads topics the robot already publishes, adds them up, and hands one summary per permit to the
robot agent. The agent stores it and sends it to the Issuer, which writes it to the blackbox (record type 63,
`ACTION_OBSERVED`).

It is off until the robot maker installs a configuration file. It reads only: it sends no command, holds no key, and
nothing in the permit path waits for it.

**What it is not.** It is no evidence that the robot did what was permitted, that it reached its goal, or that it was
safe. A signed record shows that the record was not changed later; it does not show that a sensor told the truth. It
does not stop the robot.

## 1. Parts

| Part | Where |
|---|---|
| Action observer (ROS 2) | `robot/pail_action_observer` |
| Calculation, without ROS | `robot/pail_action_observer/include/pail_action/` |
| Reader of the format and of the configuration | `cloud/internal/actionrecord/` |
| Vocabulary | `cloud/internal/actionrecord/ACTION_CHANNELS.tsv` |
| Intake in the robot agent | `cloud/cmd/pail_robot_agent/action_queue.go`, `action_run.go` |

## 2. Configuration

`/etc/pail-oem/action_observation.yaml` (`PAIL_ACTION_CONFIG`). Example: `config/action_observation.example.yaml`.
`pail_robot_agent --check-actions [file]` tells whether the file is right, before anything is started. Only the agent
reads the file; the observer gets the checked configuration from it.

- `version` (1), `robot_id`, `robot_class`, `settle_s` (0.5 to 30, default 5), `channels` (1 to 16), `delivered`.
- A channel has `id`, `kind`, `topic`, `type`, `source`, `basis` and `stop`. Kinds, types and readers are in the
  vocabulary. All joints of all channels: at most 64. Text: at most 64 characters.
- `basis` is `measured` (a sensor measured it), `estimated` (worked out from sensors) or `claimed` (a controller said
  so; this is not a measurement).
- `stop: true` marks a channel that can show whether the robot stands still. It needs `still` (at or below: not
  moving). At least one channel must have it.
- `dead_band`: motion smaller than this is not counted. Wobble larger than this is counted as distance.
- `uncertainty`: without it nothing is compared with the limits of a permit.
- `reader: wheel_joints` works out the motion of a two-wheeled base from `joints.left`, `joints.right`,
  `wheel_radius_m` and `wheel_separation_m`. `nav_msgs/msg/Odometry` needs no reader.

This version measures the motion of a base (`base_motion`). The format and the configuration know the other kinds; a
configuration that asks for them is refused at the start.

## 3. When a summary begins and ends

A summary belongs to one permit token and one stretch of it (`permit.segment`). The first of these rules that fits
applies.

| Order | Message | What happens |
|:-:|---|---|
| 1 | the gate names the live token as completed | `completed`, also when the state in the same message is `BLOCK` |
| 2 | the gate names another token as completed | nothing ends; it is counted (`late_end`) |
| 3 | `ESTOP` | `estop`; without a live permit nothing |
| 4 | `BLOCK` | `blocked`, with the reason code |
| 5 | a permit with another token | `replaced`, and a new summary begins |
| 6 | a permit while none is live | a new summary begins; the same token again is the next stretch |
| 7 | no `/pail/permit` for more than one second | `permit_lost`, at the time of the last signal |

`match` says how the end was known: `token` (the message named the permit), `state_only`, `signal` or `new_token`.
Silence of `/pail/gate_state` is not an end: a gate without commands says nothing.

A permit longer than 60 s is told in parts (`part`, `final`). Distances of the parts add up to the whole. Lengths are
measured with a monotonic clock; `start_ms` and `end_ms` are wall-clock times for display.

Every movement goes to exactly one place: the permit, `after_end` (up to `settle_s` after it), or `unlinked_motion`
(no permit was live, for 500 ms or longer).

**Not seen is not the same as not there.** The observer knows whether each of its sources has a publisher: the gate
(both `/pail/permit` and `/pail/gate_state`), every delivered-command topic and every channel topic. A summary says when
a source was not connected during its part: `gate_link` for the gate, `link` in an element of `delivered[]` or
`channels[]`. The value is `not_connected` (the whole part) or `partly`; a source that was connected all the time has
no such field. Motion measured while the gate was not connected is still an `unlinked_motion`, and its `gate_link`
says that nobody could tell whether a permit was live. The same holds for an `unlinked_motion` that begins within
`settle_s` after the gate was first heard (`partly`): a permit may have ended just before. A count of commands with a
`link` is the count of what was seen, not of what went out.

When a source stays unconnected for 60 s the observer leaves the ROS 2 network and joins it again as a new participant
(after 60 and 60 s, then 120, 240 and every 300 s; from 60 s again once everything was connected). It does not do
so while a permit is live or while a channel with `stop` measures motion. Its run and the numbers of its records go on.
Every time it writes a `gap` with the reason `link_lost`: `start_ms` is when it first saw that not everything was
connected, `end_ms` when it joined again.

## 4. Stop

| `stop.state` | Meaning |
|---|---|
| `already_still` | it stood still when the permit ended |
| `stopped` | it was seen to stop later: `first_still_after_ms`, `confirmed_after_ms` |
| `not_seen` | it was observed for `settle_s` and did not stop |
| `overlapped` | a new permit came before this could be seen |
| `not_measured` | too few samples to say |

Standing still is confirmed by three samples with different sensor times over 300 ms.

## 5. Record

One line of compact UTF-8 JSON, at most 16,384 bytes. Every key once. **A field that is not in this format is refused**,
so no raw data can travel in a record. Text is at most 64 characters, a list at most 64 elements.

| Field | Meaning |
|---|---|
| `v` (2), `entry` | `action`, `unlinked_motion`, `gap`, `heartbeat`, `module`, `conflict` |
| `robot_id`, `robot_class` | the robot |
| `observer` | `run_id` and `n` (a number for every record of one start), `build_info`, `config_sha256` |
| `permit` | `token_id`, `chain_id`, `segment`, `mode` (`enforce`, `observe` or empty), `gate_config_digest` |
| `unlinked` | `id` of a motion without a permit |
| `part`, `final`, `start_seen` | which part; whether it is the last one; whether the start was seen |
| `end` | `reason`, `match`, and `state`, `code`, `detail` as the gate sent them |
| `start_ms`, `end_ms`, `duration_ms` | time |
| `gate_link` | `not_connected` or `partly`: the observer was not connected to the gate during this part; absent when it was |
| `delivered[]` | `id`, `count`, `max_linear_mps`, `max_angular_rps` of the commands on their way to the drive; `link` as `gate_link`, for the sender of these commands |
| `stop` | `state`, `last_motion_command_ms`, `first_still_after_ms`, `confirmed_after_ms`, from the end of the permit |
| `channels[]` | `id`, `kind`, `source`, `source_auth`, `basis`, `state`, `reasons`, `samples`, `max_gap_ms`, `shared`, `dropped` (`invalid`, `same_time`, `reversed`, `late`), `uncertainty` (`linear_mps`, `angular_rps`, `joint_rps`, `joint_rad`, `joint_nm`, `force_n`, `distance_m`), `values`, `after_end`, `link` as `gate_link`, for the sender of this channel |
| `gap` | `reason`, `count` (a number or `"unknown"`, never 0 for a number nobody knows), `start_ms`, `end_ms`, `run_id` |
| `heartbeat` | `pending`, `dropped`, `late_end`, `permit_live`, `gate_connected` (both topics of the gate have a publisher), `run_id` |
| `module` | `state`, `reason`, `config_sha256` |
| `conflict` | `run_id`, `n`, `recorded_sha256`, `received_sha256` |

`channels[].state` is `ok`, `partial` or `absent`; `absent` has no `values`. The reasons are in the vocabulary.
`frozen_position` means that commands went out for a second and not one of ten or more position values changed: the
robot may have stood still, or the sensor may have frozen.

Values of `base_motion`: `distance_m`, `net_m`, `yaw_rad`, `max_linear_mps`, `max_raw_linear_mps`, `max_angular_rps`,
`max_raw_angular_rps`, `moving_ms`. `max_` is the largest median of three neighbouring speeds, `max_raw_` the largest
single one. Values of the other kinds: `joints`, `start_rad`, `end_rad`, `min_rad`, `max_rad`, `max_rps`,
`max_raw_rps`, `max_nm` (joint lists have four decimals); `start_m`, `end_m`, `max_mps`, `max_raw_mps`; `max_n`,
`holding`; `above_ms`; `gait`, `steps`, `feet_contact`; `max_tilt_rad`, `min_height_m`, `fallen`; `result`,
`max_error_rad`; `report`.

## 6. From the observer to the agent

Unix socket `/run/pail-action/action.sock` (`PAIL_ACTION_SOCK`), mode 0660, group `pail-observe`
(`PAIL_ACTION_GROUP`). Another peer is cut off. One record a line, at most 20 a second. A program of a robot without
ROS 2 may write the same records.

| Line sent | Answer |
|---|---|
| `config` | the checked configuration, one line for each part, fields apart by a tab, then `end` |
| a record | `ok`: it is on the disk. `ok duplicate`: it was there already |
| | `retry rate`, `retry full`, `retry not_stored`: send it again later |
| | `refused format`, `refused robot`, `refused conflict`: sending it again does not help |

The agent keeps a record until the Issuer says it is recorded (16 MiB). A lost answer, a restart of the agent or a cut
connection neither loses a record nor writes it twice.

## 7. From the agent to the Issuer

`TokenService.ReportActions`: `actions_json[]` (at most 64) holds `{v: 1, robot_id, boot_id, seq, action}`; `action` is
the record byte for byte. The answer names the last number recorded and the numbers that came with other content.
Nothing of it changes a permit, the attestation or the epoch.

The status of the answer is `OK`, `PARTIAL` (the journal could not be written; the agent keeps the record and sends it
again), `REFUSED` (the record after the last one recorded can never be written: over the size limit, a word outside the
vocabulary, another robot or start, a number that does not rise, not JSON) or `ERROR`. On `REFUSED` (0.2.11) the agent keeps the record on
the robot, one line in `refused.jsonl` beside its queue (`at_ms`, `boot_id`, `seq`, `sha256`, `reason`, `record`; at
most 1 MiB, beyond that counted and logged, not kept), logs its number and hash, and sends a `gap` with the same `seq` and the reason `refused` in its place; the
observer's run and number stay known, so the same record sent again is answered `ok duplicate`. If that gap is refused
too, it is kept and removed. While the disk cannot be written the record stays in the queue as it is. An agent before 0.2.11 treats `REFUSED` as an error and sends the request again.
