// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// Package actionrecord reads the summary of what a robot was observed to do while a permit was live
// (oss/spec/ACTION_RECORD.md), and the robot maker's configuration of the observer. It accepts exactly the format:
// a field the format does not have is refused, so no raw data can travel in a record.
package actionrecord

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/glowfly/pail/services/internal/buildinfo"
)

const (
	Version  = 2
	MaxBytes = 16 * 1024
	maxText  = 64
	maxList  = 64
)

type Observer struct {
	RunID        string `json:"run_id"`
	N            uint64 `json:"n"`
	BuildInfo    string `json:"build_info"`
	ConfigSHA256 string `json:"config_sha256"`
}

type Permit struct {
	TokenID          string `json:"token_id"`
	ChainID          string `json:"chain_id"`
	Segment          int    `json:"segment"`
	Mode             string `json:"mode"`
	GateConfigDigest string `json:"gate_config_digest"`
}

type Unlinked struct {
	ID int `json:"id"`
}

type End struct {
	Reason string `json:"reason"`
	Match  string `json:"match"`
	State  string `json:"state"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type Delivered struct {
	ID            string   `json:"id"`
	Count         int64    `json:"count"`
	MaxLinearMps  *float64 `json:"max_linear_mps"`
	MaxAngularRps *float64 `json:"max_angular_rps"`
	Link          string   `json:"link"` // set when the observer was not connected to the sender all the time
}

type Stop struct {
	State               string `json:"state"`
	LastMotionCommandMs *int64 `json:"last_motion_command_ms"`
	FirstStillAfterMs   *int64 `json:"first_still_after_ms"`
	ConfirmedAfterMs    *int64 `json:"confirmed_after_ms"`
}

type Dropped struct {
	Invalid  int64 `json:"invalid"`
	SameTime int64 `json:"same_time"`
	Reversed int64 `json:"reversed"`
	Late     int64 `json:"late"`
}

// Channel is one kind of measurement in one period. Values has only names the vocabulary gives to its kind.
type Channel struct {
	ID          string                     `json:"id"`
	Kind        string                     `json:"kind"`
	Source      string                     `json:"source"`
	SourceAuth  string                     `json:"source_auth"`
	Basis       string                     `json:"basis"`
	State       string                     `json:"state"`
	Reasons     []string                   `json:"reasons"`
	Samples     int64                      `json:"samples"`
	MaxGapMs    *int64                     `json:"max_gap_ms"`
	Shared      bool                       `json:"shared"`
	Dropped     Dropped                    `json:"dropped"`
	Uncertainty map[string]float64         `json:"uncertainty"`
	Values      map[string]json.RawMessage `json:"values"`
	AfterEnd    map[string]json.RawMessage `json:"after_end"`
	Link        string                     `json:"link"`
}

// Number is a value of the channel; ok is false when it was not measured.
func (c *Channel) Number(name string) (float64, bool) {
	var v float64
	if json.Unmarshal(c.Values[name], &v) != nil || len(c.Values[name]) == 0 {
		return 0, false
	}
	return v, true
}

type Gap struct {
	Reason  string          `json:"reason"`
	Count   json.RawMessage `json:"count"` // a number, or "unknown": never 0 for a number nobody knows
	StartMs int64           `json:"start_ms"`
	EndMs   int64           `json:"end_ms"`
	RunID   string          `json:"run_id"`
}

type Heartbeat struct {
	Pending int64  `json:"pending"`
	Dropped int64  `json:"dropped"`
	LateEnd int64  `json:"late_end"`
	Permit  bool   `json:"permit_live"`
	Gate    bool   `json:"gate_connected"`
	RunID   string `json:"run_id"`
}

type Module struct {
	State        string `json:"state"`
	Reason       string `json:"reason"`
	ConfigSHA256 string `json:"config_sha256"`
}

type Conflict struct {
	RunID          string `json:"run_id"`
	N              uint64 `json:"n"`
	RecordedSHA256 string `json:"recorded_sha256"`
	ReceivedSHA256 string `json:"received_sha256"`
}

type Record struct {
	V          int         `json:"v"`
	Entry      string      `json:"entry"`
	RobotID    string      `json:"robot_id"`
	RobotClass string      `json:"robot_class"`
	Observer   *Observer   `json:"observer"`
	Permit     *Permit     `json:"permit"`
	Unlinked   *Unlinked   `json:"unlinked"`
	Part       int         `json:"part"`
	Final      bool        `json:"final"`
	StartSeen  bool        `json:"start_seen"`
	End        *End        `json:"end"`
	StartMs    int64       `json:"start_ms"`
	EndMs      int64       `json:"end_ms"`
	DurationMs int64       `json:"duration_ms"`
	GateLink   string      `json:"gate_link"` // set when the observer was not connected to the gate all the time
	Delivered  []Delivered `json:"delivered"`
	Stop       *Stop       `json:"stop"`
	Channels   []Channel   `json:"channels"`
	Gap        *Gap        `json:"gap"`
	Heartbeat  *Heartbeat  `json:"heartbeat"`
	Module     *Module     `json:"module"`
	Conflict   *Conflict   `json:"conflict"`
}

// Parse reads one record. The bytes are the record: compact JSON, each key once, nothing after it.
func Parse(raw []byte) (*Record, error) {
	if len(raw) > MaxBytes {
		return nil, fmt.Errorf("action record of %d bytes, at most %d", len(raw), MaxBytes)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return nil, fmt.Errorf("action record: %w", err)
	}
	if !bytes.Equal(compact.Bytes(), raw) || !utf8.Valid(raw) {
		return nil, errors.New("action record: not compact UTF-8 JSON")
	}
	if err := shape(raw); err != nil {
		return nil, err
	}
	var r Record
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("action record: %w", err)
	}
	return &r, r.check()
}

// shape walks the JSON once: every key once per object, text and lists within their limits.
func shape(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func(key string) error
	walk = func(key string) error {
		t, err := dec.Token()
		if err != nil {
			return fmt.Errorf("action record: %w", err)
		}
		switch v := t.(type) {
		case string:
			limit := maxText
			if key == "build_info" {
				limit = 512
			}
			if utf8.RuneCountInString(v) > limit {
				return fmt.Errorf("%s: %d characters, at most %d", key, utf8.RuneCountInString(v), limit)
			}
			if (key == "gate_link" || key == "link") && !isWord("link", v) { // absent means connected; there is no word for that
				return fmt.Errorf("%s %q", key, v)
			}
		case json.Delim:
			seen, n := map[string]bool{}, 0
			for dec.More() {
				k := key
				if v == '{' {
					kt, err := dec.Token()
					if err != nil {
						return fmt.Errorf("action record: %w", err)
					}
					if k = kt.(string); seen[k] {
						return fmt.Errorf("%s: given twice", k)
					}
					seen[k] = true
				}
				if n++; v == '[' && n > maxList {
					return fmt.Errorf("%s: more than %d elements", key, maxList)
				}
				if err := walk(k); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
		return nil
	}
	if err := walk("record"); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("action record: more than one value")
	}
	return nil
}

// observerBuild: the seven-part build string of internal/buildinfo. The observer is no component of the software view, so
// its name is checked here and the other parts there.
func observerBuild(s string) bool {
	rest, ok := strings.CutPrefix(s, buildinfo.Prefix+"action_observer:")
	if !ok {
		return false
	}
	_, err := buildinfo.Parse(buildinfo.Prefix + "robot_agent:" + rest)
	return err == nil
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (r *Record) check() error {
	bad := func(format string, a ...any) error { return fmt.Errorf(r.Entry+": "+format, a...) }
	switch {
	case r.V != Version:
		return fmt.Errorf("v is %d, want %d", r.V, Version)
	case !isWord("entry", r.Entry):
		return fmt.Errorf("entry %q", r.Entry)
	case r.RobotID == "":
		return bad("no robot_id")
	}
	// each entry has its own part, and no other's
	for name, p := range map[string][2]bool{"gap": {r.Gap != nil, r.Entry == "gap"}, "heartbeat": {r.Heartbeat != nil, r.Entry == "heartbeat"},
		"module": {r.Module != nil, r.Entry == "module"}, "conflict": {r.Conflict != nil, r.Entry == "conflict"},
		"permit": {r.Permit != nil, r.Entry == "action"}, "unlinked": {r.Unlinked != nil, r.Entry == "unlinked_motion"}} {
		if p[0] != p[1] {
			return bad("%s given: %v", name, p[0])
		}
	}
	if r.Observer != nil {
		if !observerBuild(r.Observer.BuildInfo) {
			return bad("observer.build_info %q is not the build of an action observer", r.Observer.BuildInfo)
		}
		if r.Observer.RunID == "" || r.Observer.N == 0 || !hex64.MatchString(r.Observer.ConfigSHA256) {
			return bad("observer.run_id, observer.n or observer.config_sha256")
		}
	}
	switch r.Entry {
	case "gap":
		var n int64
		var s string
		if !isWord("gap_reason", r.Gap.Reason) {
			return bad("reason %q", r.Gap.Reason)
		}
		if (json.Unmarshal(r.Gap.Count, &n) != nil || n < 0) && (json.Unmarshal(r.Gap.Count, &s) != nil || s != "unknown") {
			return bad("count %s: a number or \"unknown\"", r.Gap.Count)
		}
	case "module":
		if !isWord("module_state", r.Module.State) {
			return bad("state %q", r.Module.State)
		}
	case "conflict":
		if !hex64.MatchString(r.Conflict.RecordedSHA256) || !hex64.MatchString(r.Conflict.ReceivedSHA256) || r.Conflict.RunID == "" {
			return bad("run_id or hashes")
		}
	case "action", "unlinked_motion":
		return r.checkSummary(bad)
	}
	return nil
}

func (r *Record) checkSummary(bad func(string, ...any) error) error {
	switch {
	case r.Observer == nil:
		return bad("no observer")
	case r.Part < 1 || r.DurationMs < 0 || r.StartMs <= 0 || r.EndMs <= 0:
		return bad("part, start_ms, end_ms or duration_ms")
	case r.Final != (r.End != nil):
		return bad("final is %v and end is given: %v", r.Final, r.End != nil)
	case len(r.Channels) == 0:
		return bad("no channels")
	case (r.Stop != nil) != (r.Final && r.Entry == "action"):
		return bad("stop given: %v", r.Stop != nil)
	}
	if p := r.Permit; p != nil && (p.TokenID == "" || p.Segment < 1 || !isWord("mode", p.Mode)) {
		return bad("permit.token_id, permit.segment or permit.mode %q", p.Mode)
	}
	if u := r.Unlinked; u != nil && u.ID < 1 {
		return bad("unlinked.id")
	}
	if e := r.End; e != nil && (!isWord("end_reason", e.Reason) || (e.Match != "" && !isWord("end_match", e.Match))) {
		return bad("end.reason %q or end.match %q", e.Reason, e.Match)
	}
	if s := r.Stop; s != nil && (!isWord("stop_state", s.State) || (s.State == "stopped") != (s.FirstStillAfterMs != nil && s.ConfirmedAfterMs != nil)) {
		return bad("stop.state %q", s.State)
	}
	ids := map[string]bool{}
	for _, d := range r.Delivered {
		if d.ID == "" || ids[d.ID] || d.Count < 0 {
			return bad("delivered %q", d.ID)
		}
		ids[d.ID] = true
	}
	ids = map[string]bool{}
	for i := range r.Channels {
		c := &r.Channels[i]
		if c.ID == "" || ids[c.ID] {
			return bad("channel %q", c.ID)
		}
		ids[c.ID] = true
		if err := c.check(); err != nil {
			return bad("channel %s: %v", c.ID, err)
		}
	}
	return nil
}

func (c *Channel) check() error {
	switch {
	case !isWord("kind", c.Kind):
		return fmt.Errorf("kind %q", c.Kind)
	case c.Source == "":
		return errors.New("no source")
	case !isWord("basis", c.Basis):
		return fmt.Errorf("basis %q", c.Basis)
	case !isWord("source_auth", c.SourceAuth):
		return fmt.Errorf("source_auth %q", c.SourceAuth)
	case !isWord("channel_state", c.State):
		return fmt.Errorf("state %q", c.State)
	case (c.State == "absent") != (c.Values == nil):
		return fmt.Errorf("state %s and values given: %v", c.State, c.Values != nil)
	}
	for _, w := range c.Reasons {
		if !isWord("reason", w) {
			return fmt.Errorf("reason %q", w)
		}
	}
	for n, u := range c.Uncertainty {
		if !uncertaintyKeys[n] || u < 0 {
			return fmt.Errorf("uncertainty %s", n)
		}
	}
	shapes := valuesOf(c.Kind)
	for _, m := range []map[string]json.RawMessage{c.Values, c.AfterEnd} {
		for n, v := range m {
			s, ok := shapes[n]
			if !ok {
				return fmt.Errorf("value %q is not one of %s", n, c.Kind)
			}
			if !hasShape(s, v) {
				return fmt.Errorf("value %s is not %s", n, s)
			}
		}
	}
	return nil
}

func hasShape(s string, v json.RawMessage) bool {
	if string(v) == "null" {
		return false
	}
	var to any
	switch s {
	case "number":
		to = new(float64)
	case "numbers":
		to = new([]float64)
	case "text":
		to = new(string)
	case "texts":
		to = new([]string)
	case "bool":
		to = new(bool)
	default:
		return false
	}
	return json.Unmarshal(v, to) == nil
}
