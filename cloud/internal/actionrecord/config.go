// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package actionrecord

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is the robot maker's file /etc/pail-oem/action_observation.yaml: what is measured, from which topic, and how
// far the numbers can be trusted.
type Config struct {
	Version    int                 `yaml:"version"`
	RobotID    string              `yaml:"robot_id"`
	RobotClass string              `yaml:"robot_class"`
	SettleS    float64             `yaml:"settle_s"`
	Channels   []ConfigChannel     `yaml:"channels"`
	Delivered  []ConfigDelivered   `yaml:"delivered"`
	Skills     map[string][]string `yaml:"skills"` // which channels a skill uses, for robots with two permits at once

	SHA256 string `yaml:"-"` // of the file as it was read
}

type ConfigChannel struct {
	ID               string             `yaml:"id"`
	Kind             string             `yaml:"kind"`
	Reader           string             `yaml:"reader"`
	Topic            string             `yaml:"topic"`
	Action           string             `yaml:"action"`
	Type             string             `yaml:"type"`
	Joints           yaml.Node          `yaml:"joints"`
	WheelRadiusM     float64            `yaml:"wheel_radius_m"`
	WheelSeparationM float64            `yaml:"wheel_separation_m"`
	Source           string             `yaml:"source"`
	Basis            string             `yaml:"basis"`
	Stop             *bool              `yaml:"stop"`
	Still            map[string]float64 `yaml:"still"`
	DeadBand         map[string]float64 `yaml:"dead_band"`
	Uncertainty      map[string]float64 `yaml:"uncertainty"`
	FallDeg          float64            `yaml:"fall_deg"`
	MaxGapMs         int                `yaml:"max_gap_ms"`

	JointNames  []string `yaml:"-"`
	Left, Right string   `yaml:"-"`
}

type ConfigDelivered struct {
	ID       string   `yaml:"id"`
	Channels []string `yaml:"channels"`
	Topic    string   `yaml:"topic"`
	Action   string   `yaml:"action"`
	Type     string   `yaml:"type"`
}

const (
	maxChannels = 16
	maxJoints   = 64
)

var (
	stillKeys       = map[string]bool{"linear_mps": true, "angular_rps": true, "joint_rps": true}
	deadBandKeys    = map[string]bool{"distance_m": true, "yaw_rad": true, "joint_rad": true}
	uncertaintyKeys = map[string]bool{"linear_mps": true, "angular_rps": true, "joint_rps": true, "joint_rad": true, "joint_nm": true, "force_n": true, "distance_m": true}
	stillOf         = map[string][]string{"base_motion": {"linear_mps", "angular_rps"}, "joint_group": {"joint_rps"}}
)

// ParseConfig reads the file for this robot. An error names the item that is wrong.
func ParseConfig(raw []byte, robot string) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file is empty")
		}
		return nil, err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("more than one document")
	}
	sum := sha256.Sum256(raw)
	c.SHA256 = hex.EncodeToString(sum[:])
	return &c, c.check(robot)
}

func (c *Config) check(robot string) error {
	if c.SettleS == 0 {
		c.SettleS = 5
	}
	switch {
	case c.Version != 1:
		return fmt.Errorf("version is %d, want 1", c.Version)
	case c.RobotID != robot:
		return fmt.Errorf("robot_id is %q, this robot is %q", c.RobotID, robot)
	case !(c.SettleS >= 0.5 && c.SettleS <= 30):
		return fmt.Errorf("settle_s is %v, want 0.5 to 30", c.SettleS)
	case len(c.Channels) == 0 || len(c.Channels) > maxChannels:
		return fmt.Errorf("channels: %d, want 1 to %d", len(c.Channels), maxChannels)
	case len(c.Delivered) > maxChannels:
		return fmt.Errorf("delivered: %d, at most %d", len(c.Delivered), maxChannels)
	}
	if err := texts("", map[string]string{"robot_id": c.RobotID, "robot_class": c.RobotClass}, true); err != nil {
		return err
	}
	ids, joints, stops := map[string]bool{}, 0, 0
	for i := range c.Channels {
		ch := &c.Channels[i]
		at := "channel " + strconv.Quote(ch.ID) + ": "
		if ids[ch.ID] {
			return fmt.Errorf("%sthe id is used twice", at)
		}
		ids[ch.ID] = true
		if err := ch.check(at); err != nil {
			return err
		}
		if joints += len(ch.JointNames); joints > maxJoints {
			return fmt.Errorf("%sjoints: %d in all channels, at most %d", at, joints, maxJoints)
		}
		if *ch.Stop {
			stops++
		}
	}
	if stops == 0 {
		return errors.New("stop: at least one channel must show whether the robot stands still (stop: true)")
	}
	names := map[string]bool{}
	for _, d := range c.Delivered {
		at := "delivered " + strconv.Quote(d.ID) + ": "
		if err := texts(at, map[string]string{"id": d.ID, "type": d.Type, "topic": d.Topic + d.Action}, true); err != nil {
			return err
		}
		if !isWord("delivered_type", d.Type) {
			return fmt.Errorf("%stype %q is not known", at, d.Type)
		}
		if names[d.ID] || len(d.Channels) == 0 {
			return fmt.Errorf("%sthe id is used twice, or channels is empty", at)
		}
		names[d.ID] = true
		for _, x := range d.Channels {
			if !ids[x] {
				return fmt.Errorf("%schannel %q is not in channels", at, x)
			}
		}
	}
	for s, l := range c.Skills {
		for _, x := range l {
			if !ids[x] {
				return fmt.Errorf("skill %q: channel %q is not in channels", s, x)
			}
		}
	}
	return nil
}

func (ch *ConfigChannel) check(at string) error {
	if err := texts(at, map[string]string{"id": ch.ID, "kind": ch.Kind, "type": ch.Type, "source": ch.Source, "basis": ch.Basis, "topic": ch.Topic + ch.Action}, true); err != nil {
		return err
	}
	switch {
	case !isWord("kind", ch.Kind):
		return fmt.Errorf("%skind %q is not known", at, ch.Kind)
	case !isWord("basis", ch.Basis):
		return fmt.Errorf("%sbasis %q is not measured, estimated or claimed", at, ch.Basis)
	case ch.Stop == nil:
		return fmt.Errorf("%sstop is missing", at)
	case ch.Topic != "" && ch.Action != "":
		return fmt.Errorf("%stopic and action are both given", at)
	}
	types := vocabulary[wordKey{"type", ch.Kind}]
	if _, ok := types[ch.Type+"\t"+ch.Reader]; !ok {
		return fmt.Errorf("%stype %q with reader %q cannot give %s", at, ch.Type, ch.Reader, ch.Kind)
	}
	if ch.MaxGapMs == 0 {
		ch.MaxGapMs = 500
	}
	if ch.MaxGapMs < 10 || ch.MaxGapMs > 10000 {
		return fmt.Errorf("%smax_gap_ms is %d, want 10 to 10000", at, ch.MaxGapMs)
	}
	for _, m := range []struct {
		name string
		v    map[string]float64
		ok   map[string]bool
	}{{"still", ch.Still, stillKeys}, {"dead_band", ch.DeadBand, deadBandKeys}, {"uncertainty", ch.Uncertainty, uncertaintyKeys}} {
		for k, v := range m.v {
			if !m.ok[k] {
				return fmt.Errorf("%s%s: %q is not known", at, m.name, k)
			}
			if !(v >= 0 && v < 1e6) {
				return fmt.Errorf("%s%s.%s is %v, want 0 or more", at, m.name, k, v)
			}
		}
	}
	if *ch.Stop {
		need, ok := stillOf[ch.Kind]
		if !ok || ch.Basis == "claimed" {
			return fmt.Errorf("%sstop: a channel of kind %s and basis %s cannot show that the robot stands still", at, ch.Kind, ch.Basis)
		}
		for _, k := range need {
			if ch.Still[k] <= 0 {
				return fmt.Errorf("%sstill.%s is needed when stop is true", at, k)
			}
		}
	}
	return ch.joints(at)
}

func (ch *ConfigChannel) joints(at string) error {
	wheels := ch.Reader == "wheel_joints"
	for name, v := range map[string]float64{"wheel_radius_m": ch.WheelRadiusM, "wheel_separation_m": ch.WheelSeparationM} {
		if wheels && !(v > 0 && v < 100) || !wheels && v != 0 {
			return fmt.Errorf("%s%s is %v", at, name, v)
		}
	}
	if math.IsNaN(ch.FallDeg) || ch.FallDeg < 0 || ch.FallDeg > 180 {
		return fmt.Errorf("%sfall_deg is %v", at, ch.FallDeg)
	}
	if wheels {
		var m map[string]string
		if ch.Joints.Decode(&m) != nil || len(m) != 2 || m["left"] == "" || m["right"] == "" || m["left"] == m["right"] {
			return fmt.Errorf("%sjoints: the names of left and right are needed", at)
		}
		ch.Left, ch.Right = m["left"], m["right"]
		ch.JointNames = []string{ch.Left, ch.Right}
	} else if !ch.Joints.IsZero() {
		if err := ch.Joints.Decode(&ch.JointNames); err != nil {
			return fmt.Errorf("%sjoints: a list of names is needed", at)
		}
	}
	if (ch.Kind == "joint_group" || ch.Kind == "gripper") && len(ch.JointNames) == 0 {
		return fmt.Errorf("%sjoints is missing", at)
	}
	seen := map[string]bool{}
	for _, j := range ch.JointNames {
		if err := texts(at, map[string]string{"joints": j}, true); err != nil {
			return err
		}
		if seen[j] {
			return fmt.Errorf("%sjoints: %q is given twice", at, j)
		}
		seen[j] = true
	}
	return nil
}

// texts checks names: 1 to 64 printable ASCII characters.
func texts(at string, m map[string]string, need bool) error {
	for k, v := range m {
		if need && v == "" {
			return fmt.Errorf("%s%s is missing", at, k)
		}
		if len(v) > maxText {
			return fmt.Errorf("%s%s: %d characters, at most %d", at, k, len(v), maxText)
		}
		for i := 0; i < len(v); i++ {
			if v[i] < 0x20 || v[i] > 0x7e || strings.IndexByte(`"\<>&`, v[i]) >= 0 {
				return fmt.Errorf("%s%s: the character at place %d cannot be used", at, k, i+1)
			}
		}
	}
	return nil
}

// NotMeasured names the channels this version of the observer has no calculation for.
func (c *Config) NotMeasured() []string {
	var out []string
	for _, ch := range c.Channels {
		if ch.Kind != "base_motion" || (ch.Reader != "wheel_joints" && ch.Type != "nav_msgs/msg/Odometry") {
			out = append(out, ch.ID+" ("+ch.Kind+")")
		}
	}
	return out
}

// Lines is the checked configuration as the observer reads it: one record a line, fields apart by a tab.
func (c *Config) Lines() string {
	var b strings.Builder
	num := func(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }
	opt := func(m map[string]float64, k string) string {
		if v, ok := m[k]; ok {
			return num(v)
		}
		return "-"
	}
	line := func(f ...string) { b.WriteString(strings.Join(f, "\t") + "\n") }
	line("config", c.SHA256, c.RobotID, c.RobotClass, num(c.SettleS))
	for _, ch := range c.Channels {
		stop := "0"
		if *ch.Stop {
			stop = "1"
		}
		line("channel", ch.ID, ch.Kind, ch.Reader, ch.Topic, ch.Type, ch.Source, ch.Basis, ch.Left, ch.Right, num(ch.WheelRadiusM), num(ch.WheelSeparationM), stop,
			num(ch.Still["linear_mps"]), num(ch.Still["angular_rps"]), num(ch.DeadBand["distance_m"]), num(ch.DeadBand["yaw_rad"]),
			opt(ch.Uncertainty, "linear_mps"), opt(ch.Uncertainty, "angular_rps"), strconv.Itoa(ch.MaxGapMs))
	}
	for _, d := range c.Delivered {
		line("delivered", d.ID, d.Topic, d.Type, strings.Join(d.Channels, ","))
	}
	line("end")
	return b.String()
}
