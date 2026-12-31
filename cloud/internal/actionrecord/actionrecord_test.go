// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package actionrecord

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func example(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// T-CFG1: a complete configuration of each kind of robot is read.
func TestCFG1_FourRobots(t *testing.T) {
	for name, want := range map[string]struct {
		robot, class string
		channels     int
		notMeasured  int
	}{"tb3": {"robot-01", "diff_drive_amr", 1, 0}, "arm": {"robot-02", "arm", 3, 3}, "quadruped": {"robot-03", "quadruped", 3, 3}, "humanoid": {"robot-04", "humanoid", 5, 4}} {
		c, err := ParseConfig(example(t, name), want.robot)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.RobotClass != want.class || len(c.Channels) != want.channels || len(c.NotMeasured()) != want.notMeasured || len(c.SHA256) != 64 {
			t.Errorf("%s: class %s, %d channels, not measured %v", name, c.RobotClass, len(c.Channels), c.NotMeasured())
		}
	}
}

// T-CFG2: each mistake is refused, and the message names what is wrong.
func TestCFG2_MistakesAreNamed(t *testing.T) {
	tb3 := string(example(t, "tb3"))
	edit := func(old, new string) string {
		if strings.Count(tb3, old) < 1 {
			t.Fatalf("no %q in the example", old)
		}
		return strings.Replace(tb3, old, new, 1)
	}
	ch := tb3[strings.Index(tb3, "  - id: base"):strings.Index(tb3, "delivered:")]
	var many strings.Builder
	for i := 0; i < 17; i++ {
		many.WriteString(strings.Replace(ch, "id: base", fmt.Sprintf("id: base%d", i), 1))
	}
	joints := make([]string, 65)
	for i := range joints {
		joints[i] = fmt.Sprintf("j%d", i)
	}
	arm := strings.Replace(string(example(t, "arm")), "[joint1, joint2, joint3, joint4]", "["+strings.Join(joints, ", ")+"]", 1)
	for name, c := range map[string]struct{ text, robot, says string }{
		"unknown item":         {edit("settle_s: 5", "settle_s: 5\nsettle: 1"), "robot-01", "settle"},
		"unknown channel item": {edit("    basis: measured", "    basis: measured\n    colour: red"), "robot-01", "colour"},
		"same id twice":        {edit("channels:\n", "channels:\n"+ch), "robot-01", "base"},
		"kind":                 {edit("kind: base_motion", "kind: flying"), "robot-01", "flying"},
		"basis":                {edit("basis: measured", "basis: sure"), "robot-01", "sure"},
		"no basis":             {edit("    basis: measured\n", ""), "robot-01", "basis"},
		"no source":            {edit("    source: wheel_encoder\n", ""), "robot-01", "source"},
		"no stop":              {edit("    stop: true\n", ""), "robot-01", "stop"},
		"other robot":          {tb3, "robot-09", "robot-09"},
		"version":              {edit("version: 1", "version: 2"), "robot-01", "version"},
		"65 joints":            {arm, "robot-02", "joints"},
		"17 channels":          {edit(ch, many.String()), "robot-01", "channels"},
		"negative uncertainty": {edit("uncertainty: {linear_mps: 0.005", "uncertainty: {linear_mps: -0.005"), "robot-01", "uncertainty"},
		"no stop channel":      {edit("stop: true", "stop: false"), "robot-01", "stop"},
		"stop without still":   {edit("    still: {linear_mps: 0.005, angular_rps: 0.02}\n", ""), "robot-01", "still"},
		"long text":            {edit("source: wheel_encoder", "source: "+strings.Repeat("x", 65)), "robot-01", "source"},
		"reader":               {edit("reader: wheel_joints", "reader: magic"), "robot-01", "magic"},
		"type of the reader":   {edit("type: sensor_msgs/msg/JointState", "type: std_msgs/msg/String"), "robot-01", "std_msgs/msg/String"},
		"no wheel radius":      {edit("    wheel_radius_m: 0.033\n", ""), "robot-01", "wheel_radius_m"},
		"no wheel joint":       {edit("joints: {left: wheel_left_joint, right: wheel_right_joint}", "joints: {left: wheel_left_joint}"), "robot-01", "joints"},
		"command of nobody":    {edit("channels: [base]", "channels: [leg]"), "robot-01", "leg"},
		"infinite value":       {edit("wheel_radius_m: 0.033", "wheel_radius_m: .inf"), "robot-01", "wheel_radius_m"},
		"tab in a name":        {edit("topic: /joint_states", "topic: \"/joint\\tstates\""), "robot-01", "topic"},
		"settle":               {edit("settle_s: 5", "settle_s: 900"), "robot-01", "settle_s"},
		"empty":                {"", "robot-01", ""},
		"two documents":        {tb3 + "---\nversion: 1\n", "robot-01", "document"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseConfig([]byte(c.text), c.robot)
			if err == nil || !strings.Contains(err.Error(), c.says) {
				t.Fatalf("%v, want an error that names %q", err, c.says)
			}
		})
	}
}

// The observer is given the checked configuration as lines of plain fields.
func TestCFG_LinesForTheObserver(t *testing.T) {
	c, err := ParseConfig(example(t, "tb3"), "robot-01")
	if err != nil {
		t.Fatal(err)
	}
	want := "config\t" + c.SHA256 + "\trobot-01\tdiff_drive_amr\t5\n" +
		"channel\tbase\tbase_motion\twheel_joints\t/joint_states\tsensor_msgs/msg/JointState\twheel_encoder\tmeasured\twheel_left_joint\twheel_right_joint\t0.033\t0.287\t1\t0.005\t0.02\t0.002\t0.01\t0.005\t0.02\t500\n" +
		"delivered\tdrive\t/drive_cmd_vel\tgeometry_msgs/msg/Twist\tbase\nend\n"
	if got := c.Lines(); got != want {
		t.Fatalf("%q\nwant\n%q", got, want)
	}
}

func producer(t *testing.T) [][]byte {
	t.Helper()
	b, err := os.ReadFile("testdata/observer_output.jsonl") // written by pail_action_observer/test/test_recorder.cpp
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Split(bytes.TrimSpace(b), []byte("\n"))
}

// One summary of each kind of robot: values of every channel kind.
func summaries() map[string]string {
	ch := func(id, kind, basis, values string) string {
		return `{"id":"` + id + `","kind":"` + kind + `","source":"s","source_auth":"none","basis":"` + basis + `","state":"ok","reasons":[],"samples":10,"max_gap_ms":20,"dropped":{"invalid":0,"same_time":0,"reversed":0,"late":0},"values":` + values + `}`
	}
	body := func(class string, chans ...string) string {
		return `{"v":2,"entry":"action","robot_id":"robot-01","robot_class":"` + class + `","observer":{"run_id":"9f","n":42,"build_info":"pail-build:v1:action_observer:0.2.11:-:-:-","config_sha256":"` + strings.Repeat("ab", 32) + `"},"permit":{"token_id":"t","chain_id":"c","segment":1,"mode":"enforce","gate_config_digest":"d"},"part":1,"final":true,"start_seen":true,"end":{"reason":"completed","match":"token","state":"BLOCK","code":"ERR_TOKEN_CONSUMED","detail":"complete:timeout"},"start_ms":1797853985328,"end_ms":1797853996705,"duration_ms":11377,"delivered":[],"stop":{"state":"overlapped"},"channels":[` + strings.Join(chans, ",") + `]}`
	}
	base := ch("base", "base_motion", "estimated", `{"distance_m":0.55,"net_m":0.55,"yaw_rad":0,"max_linear_mps":0.05,"max_raw_linear_mps":0.05}`)
	arm := ch("arm", "joint_group", "measured", `{"joints":["j1","j2"],"start_rad":[0,0],"end_rad":[1,0.5],"min_rad":[0,0],"max_rad":[1,0.5],"max_rps":[0.5,0.2],"max_raw_rps":[0.5,0.2],"max_nm":[3,2]}`)
	hand := ch("hand", "gripper", "measured", `{"start_m":0.02,"end_m":0,"max_n":4,"holding":true}`)
	pose := ch("pose", "posture", "measured", `{"max_tilt_rad":0.1,"min_height_m":0.3,"fallen":false}`)
	return map[string]string{
		"wheels": body("diff_drive_amr", base),
		"arm": body("arm", arm, hand, ch("tool", "tool_motion", "estimated", `{"start_m":[0,0,0],"end_m":[0.1,0,0],"distance_m":0.1,"max_mps":0.2,"max_raw_mps":0.2}`),
			ch("result", "controller_result", "claimed", `{"result":-4,"max_error_rad":0.2}`), ch("force", "contact_force", "measured", `{"max_n":12,"above_ms":0}`)),
		"quadruped": body("quadruped", base, pose, ch("steps", "gait", "claimed", `{"gait":"trot","steps":12,"feet_contact":[1,0,1,0]}`)),
		"humanoid":  body("humanoid", base, arm, hand, pose, ch("said", "robot_report", "claimed", `{"report":"done"}`)),
	}
}

// T-FMT1: one reader for every robot; nothing in it branches on the robot class.
func TestFMT1_OneReader(t *testing.T) {
	for name, s := range summaries() {
		if _, err := Parse([]byte(s)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	out := producer(t)
	seen := map[string]int{}
	for _, l := range out { // what the observer itself wrote in its own tests
		r, err := Parse(l)
		if err != nil {
			t.Fatalf("%v\n%s", err, l)
		}
		seen[r.Entry]++
	}
	if seen["action"] < 40 || seen["unlinked_motion"] < 5 {
		t.Fatalf("%v", seen)
	}
	src, err := os.ReadFile("actionrecord.go")
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile(`diff_drive|quadruped|humanoid|"arm"`).Find(src); m != nil {
		t.Fatalf("the reader names a robot class: %s", m)
	}
}

// T-FMT2, T-FMT3: no source or basis; a field the format does not have; long text; long lists; words outside the vocabulary.
func TestFMT23_WhatIsNotTheFormatIsRefused(t *testing.T) {
	ok := summaries()["arm"]
	n65 := "[" + strings.TrimSuffix(strings.Repeat("0,", 65), ",") + "]"
	for name, e := range map[string][2]string{
		"no source":            {`"source":"s",`, ``},
		"no basis":             {`"basis":"measured",`, ``},
		"basis":                {`"basis":"measured"`, `"basis":"sure"`},
		"extra field":          {`"part":1`, `"raw":"AAAA","part":1`},
		"extra channel field":  {`"samples":10`, `"samples":10,"trace":[1,2]`},
		"extra value":          {`"max_n":4`, `"max_n":4,"trace":[1,2]`},
		"value of other kind":  {`"holding":true`, `"distance_m":1`},
		"65 characters":        {`"source":"s"`, `"source":"` + strings.Repeat("x", 65) + `"`},
		"65 elements":          {`"start_rad":[0,0]`, `"start_rad":` + n65},
		"text for a number":    {`"result":-4`, `"result":"-4"`},
		"no token":             {`"token_id":"t"`, `"token_id":""`},
		"entry":                {`"entry":"action"`, `"entry":"photo"`},
		"end reason":           {`"reason":"completed"`, `"reason":"success"`},
		"stop state":           {`"state":"overlapped"`, `"state":"safe"`},
		"absent with values":   {`"state":"ok"`, `"state":"absent"`},
		"version":              {`"v":2`, `"v":3`},
		"no observer":          {`"n":42`, `"n":0`},
		"build of another":     {`action_observer:0.2.11`, `pep_gate:0.2.11`},
		"final without an end": {`"end":{"reason":"completed","match":"token","state":"BLOCK","code":"ERR_TOKEN_CONSUMED","detail":"complete:timeout"},`, ``},
		"time backwards":       {`"duration_ms":11377`, `"duration_ms":-1`},
		"unknown reason":       {`"reasons":[]`, `"reasons":["bored"]`},
		"spaces":               {`"v":2,`, `"v":2, `},
		"key twice":            {`"part":1`, `"part":1,"part":2`},
		"second value":         {`]}`, `]} {}`},
	} {
		if !strings.Contains(ok, e[0]) {
			t.Fatalf("%s: %q is not in the summary", name, e[0])
		}
		s := strings.Replace(ok, e[0], e[1], 1)
		if name == "second value" {
			s = ok + "{}"
		}
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	gap := func(g string) string {
		return `{"v":2,"entry":"gap","robot_id":"robot-01","gap":` + g + `}`
	}
	if _, err := Parse([]byte(gap(`{"reason":"observer_lost","count":"unknown","start_ms":1,"end_ms":2}`))); err != nil {
		t.Error(err)
	}
	if _, err := Parse([]byte(gap(`{"reason":"observer_overflow","count":3,"start_ms":1,"end_ms":2}`))); err != nil {
		t.Error(err)
	}
	for _, g := range []string{`{"reason":"observer_lost","start_ms":1,"end_ms":2}`, `{"reason":"x","count":1,"start_ms":1,"end_ms":2}`, `{"reason":"observer_lost","count":"many","start_ms":1,"end_ms":2}`} {
		if _, err := Parse([]byte(gap(g))); err == nil {
			t.Errorf("accepted: %s", g)
		}
	}
}

// T-FMT5: 30 joints within 4,096 bytes (joint lists have four decimals: 0.1 mrad is far below what an encoder resolves); 16,384 bytes accepted, 16,385 refused.
func TestFMT5_Sizes(t *testing.T) {
	nums := func(n int, v string) string { return "[" + strings.TrimSuffix(strings.Repeat(v+",", n), ",") + "]" }
	names := make([]string, 30)
	for i := range names {
		names[i] = fmt.Sprintf(`"l_shoulder_%02d"`, i)
	}
	j := `{"joints":[` + strings.Join(names, ",") + `],"start_rad":` + nums(30, "-1.2346") + `,"end_rad":` + nums(30, "-1.2346") + `,"min_rad":` + nums(30, "-1.2346") + `,"max_rad":` + nums(30, "-1.2346") + `,"max_rps":` + nums(30, "0.1235") + `,"max_raw_rps":` + nums(30, "0.1235") + `,"max_nm":` + nums(30, "12.3457") + `}`
	s := summaries()["humanoid"]
	i := strings.Index(s, `{"joints"`)
	s = s[:i] + j + s[i+strings.Index(s[i:], "}")+1:]
	if _, err := Parse([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if len(s) > 4096 {
		t.Errorf("a robot with 30 joints: %d bytes", len(s))
	}
	// grown with permitted channels only, to the byte
	base := summaries()["wheels"]
	grow := func(size int) []byte {
		b := base
		k := strings.LastIndex(b, `]}`)
		one := b[strings.Index(b, `{"id":"base"`):k]
		for n := 0; ; n++ {
			c := strings.Replace(one, `"id":"base"`, fmt.Sprintf(`"id":"c%02d"`, n), 1)
			c = strings.Replace(c, `"distance_m":0.55`, `"distance_m":0.`+strings.Repeat("5", 700), 1)
			if len(b)+len(c)+1 > size || n == 15 {
				break
			}
			b = b[:k] + "," + c + b[k:]
			k = strings.LastIndex(b, `]}`)
		}
		i := strings.Index(b, `"net_m":0.55`) + len(`"net_m":0.55`)
		return []byte(b[:i] + strings.Repeat("5", size-len(b)) + b[i:])
	}
	if b := grow(MaxBytes); len(b) != 16384 {
		t.Fatalf("%d", len(b))
	} else if _, err := Parse(b); err != nil {
		t.Errorf("16,384 bytes: %v", err)
	}
	if _, err := Parse(grow(MaxBytes + 1)); err == nil || !strings.Contains(err.Error(), "16385") {
		t.Errorf("16,385 bytes: %v", err)
	}
}

// T-FMT4: the vocabulary file is the one list; the words the C++ writer knows are in it, and the ones it can write are all there.
// T-AL-F1..F5: whether a source was connected (gate_link, delivered[].link, channels[].link) and the gap of a rejoin.
// The accepted records are what the observer wrote in its own tests; the refused ones are those with another word.
func TestAL_Links(t *testing.T) {
	want := map[string]string{ // what must be among the observer's records -> the entry it is on
		`"gate_link":"not_connected"`: "unlinked_motion",
		`"gate_link":"partly"`:        "action",
		`"link":"not_connected"}`:     "action", // of a delivered command (T-AL-R5)
		`"link":"partly"}`:            "action", // of a channel (T-AL-R6)
	}
	found := map[string][]byte{}
	for _, l := range producer(t) {
		for w, entry := range want {
			if bytes.Contains(l, []byte(w)) && bytes.Contains(l, []byte(`"entry":"`+entry+`"`)) && found[w] == nil {
				found[w] = l
			}
		}
	}
	for w := range want {
		l := found[w]
		if l == nil {
			t.Errorf("the observer's records have no %s", w)
			continue
		}
		r, err := Parse(l) // F1, F2
		if err != nil {
			t.Errorf("%s: %v", w, err)
			continue
		}
		word := strings.Trim(strings.SplitN(w, ":", 2)[1], `"}`)
		switch {
		case strings.HasPrefix(w, `"gate_link"`) && r.GateLink != word:
			t.Errorf("gate_link %q, want %q", r.GateLink, word)
		case w == `"link":"not_connected"}` && (len(r.Delivered) == 0 || r.Delivered[0].Link != word):
			t.Errorf("delivered link not read: %s", l)
		case w == `"link":"partly"}` && (len(r.Channels) == 0 || r.Channels[0].Link != word):
			t.Errorf("channel link not read: %s", l)
		}
		for _, bad := range []string{`"connected"`, `"maybe"`, `""`, `1`, `true`} { // F3, F4
			m := strings.Replace(string(l), `"`+word+`"`, bad, 1)
			if m == string(l) {
				t.Fatalf("nothing replaced in %s", l)
			}
			if _, err := Parse([]byte(m)); err == nil {
				t.Errorf("%s with %s: accepted", w, bad)
			}
		}
	}
	gap := `{"v":2,"entry":"gap","robot_id":"robot-01","gap":{"reason":"link_lost","count":"unknown","start_ms":1,"end_ms":2}}`
	if _, err := Parse([]byte(gap)); err != nil { // F5
		t.Error(err)
	}
	for w := range Words("link") { // F6: the words of the vocabulary are the ones the observer writes
		b, err := os.ReadFile("../../../../pail_ws/src/pail_action_observer/include/pail_action/recorder.hpp")
		if err != nil {
			b, err = os.ReadFile("../../../robot/pail_action_observer/include/pail_action/recorder.hpp")
		}
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), `"`+w+`"`) {
			t.Errorf("link %q is never written by the observer", w)
		}
	}
	if len(Words("link")) != 2 {
		t.Errorf("link words: %v", Words("link"))
	}
}

func TestFMT4_OneVocabulary(t *testing.T) {
	const header = "pail_action_observer/include/pail_action/recorder.hpp"
	b, err := os.ReadFile("../../../../pail_ws/src/" + header)
	if err != nil { // the layout of the public Core
		b, err = os.ReadFile("../../../robot/" + header)
	}
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	all := map[string]bool{}
	for _, s := range []string{"channel_state", "reason", "stop_state", "end_reason", "end_match"} {
		for w := range Words(s) {
			all[w] = true
			if !strings.Contains(src, `"`+w+`"`) {
				t.Errorf("%s %q is never written by the observer", s, w)
			}
		}
	}
	for _, m := range regexp.MustCompile(`(?:stop_state_ = (?:since <= s->end \? )?|end_open\([^;]*?, |end_unlinked\([^;]*?, |a\.\w+(?: > 0)?, |gap_end, )"([a-z_]+)"`).FindAllStringSubmatch(src, -1) {
		if !all[m[1]] {
			t.Errorf("the observer writes %q, which the vocabulary does not have", m[1])
		}
	}
	for w := range valuesOf("base_motion") {
		if !strings.Contains(src, `"`+w+`"`) {
			t.Errorf("value %q is never written", w)
		}
	}
}
