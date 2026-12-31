// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// S-0 (per-robot software view, test LLD v2): the installed-software view per
// robot. Expected values come from chains this test writes itself (record
// times set by the test) and SBOM hashes it computes; the old-response
// baseline was captured from the code before the change (testdata/s0_baseline).
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glowfly/pail/services/internal/blackbox"
	devcrypto "github.com/glowfly/pail/services/internal/crypto"
	"github.com/glowfly/pail/services/internal/signer"
)

type fleetRec struct {
	ms      uint64
	payload map[string]any
}

// fleetChain writes records with the times the test chooses.
func fleetChain(t *testing.T, recs []fleetRec) (bbDir, sbomDir string) {
	t.Helper()
	bbDir = filepath.Join(t.TempDir(), "bb")
	sbomDir = filepath.Join(t.TempDir(), "sbom")
	for _, d := range []string{bbDir, sbomDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	w, err := blackbox.OpenDir(bbDir, blackbox.Config{
		Signer: signer.NewLocal(&devcrypto.Keypair{Public: pub, Private: priv, KeyID: "k"}), IdleFlushAfter: -1})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		b, _ := json.Marshal(r.payload)
		typ := blackbox.RecordAttestation
		if r.payload["kind"] == "CONFIG_SEALED" {
			typ = blackbox.RecordConfigSealed
		}
		if err := w.Append(typ, r.ms, b); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return bbDir, sbomDir
}

func gate(robot, ver, sbom string) map[string]any {
	p := map[string]any{"kind": "ATTESTATION", "component": "pep_gate",
		"build_info": "pail-build:v1:pep_gate:" + ver + ":4a3a441:-:" + sbom}
	if robot != "-" {
		p["robot_id"] = robot
	}
	return p
}

func agent(robot, ver string) map[string]any {
	p := map[string]any{"kind": "ATTESTATION", "component": "robot_agent",
		"build_info": "pail-build:v1:robot_agent:" + ver + ":4a3a441:-:-"}
	if robot != "-" {
		p["robot_id"] = robot
	}
	return p
}

func issuerSelf() map[string]any {
	return map[string]any{"kind": "ATTESTATION", "component": "issuer", "robot_id": "",
		"build_info": "pail-build:v1:issuer:0.2.10:4a3a441:-:-", "verdict": "SELF"}
}

func call(t *testing.T, bb, sb, method, query string) (int, []byte) {
	t.Helper()
	rec := httptest.NewRecorder()
	softwareHandler(bb, sb)(rec, httptest.NewRequest(method, "/v1/telemetry/software"+query, nil))
	return rec.Code, rec.Body.Bytes()
}

type v2row struct {
	RobotID     string `json:"robot_id"`
	Attribution string `json:"attribution"`
	Component   string `json:"component"`
	BuildInfo   string `json:"build_info"`
	Source      string `json:"source"`
	SBOM        struct {
		File  string `json:"file"`
		State string `json:"state"`
		Note  string `json:"note"`
	} `json:"sbom"`
}

type v2resp struct {
	Version             int      `json:"version"`
	Source              string   `json:"source"`
	Meaning             string   `json:"meaning"`
	Robots              []string `json:"robots"`
	UnattributedRecords int      `json:"unattributed_records"`
	Components          []v2row  `json:"components"`
	Errors              []string `json:"errors"`
}

func v2(t *testing.T, bb, sb string) v2resp {
	t.Helper()
	code, body := call(t, bb, sb, "GET", "?v=2")
	if code != http.StatusOK {
		t.Fatalf("v2: %d %s", code, body)
	}
	var r v2resp
	if err := json.Unmarshal(body, &r); err != nil || r.Version != 2 {
		t.Fatalf("v2 body: %v %s", err, body)
	}
	return r
}

func keys(r v2resp) []string {
	var out []string
	for _, c := range r.Components {
		out = append(out, c.Attribution+":"+c.RobotID+"/"+c.Component)
	}
	return out
}

func row(t *testing.T, r v2resp, attr, robot, comp string) v2row {
	t.Helper()
	for _, c := range r.Components {
		if c.Attribution == attr && c.RobotID == robot && c.Component == comp {
			return c
		}
	}
	t.Fatalf("no row %s:%s/%s in %v", attr, robot, comp, keys(r))
	return v2row{}
}

const msT = 5000

func TestS0_1_EachRobotItsOwnBuild(t *testing.T) {
	bb, sb := fleetChain(t, []fleetRec{{msT, issuerSelf()}, {msT, gate("robot-01", "0.2.10", "-")}, {msT, gate("robot-02", "0.2.9", "-")}})
	r := v2(t, bb, sb)
	if !strings.Contains(row(t, r, "robot", "robot-01", "pep_gate").BuildInfo, ":0.2.10:") ||
		!strings.Contains(row(t, r, "robot", "robot-02", "pep_gate").BuildInfo, ":0.2.9:") {
		t.Fatalf("each robot must show its own build: %+v", r.Components)
	}
	if strings.Join(r.Robots, ",") != "robot-01,robot-02" || r.Meaning != "last_recorded_build" {
		t.Fatalf("robots %v meaning %q", r.Robots, r.Meaning)
	}
}

func TestS0_3_EmptyChainFiveRows(t *testing.T) {
	bb, sb := fleetChain(t, nil)
	r := v2(t, bb, sb)
	want := "shared:/issuer,shared:/telemetryd,none:/pep_gate,none:/robot_agent,none:/permit_mirror"
	if strings.Join(keys(r), ",") != want || len(r.Robots) != 0 || r.UnattributedRecords != 0 {
		t.Fatalf("empty chain: %v robots=%v", keys(r), r.Robots)
	}
	for _, c := range r.Components {
		if c.Source != "unsealed" {
			t.Fatalf("empty chain row sealed: %+v", c)
		}
	}
}

func TestS0_7_UnattributedRecords(t *testing.T) {
	// b: only a gate record without robot_id
	bb, sb := fleetChain(t, []fleetRec{{msT, gate("-", "0.1", "-")}})
	r := v2(t, bb, sb)
	want := "shared:/issuer,shared:/telemetryd,unattributed:/pep_gate,none:/robot_agent,none:/permit_mirror"
	if strings.Join(keys(r), ",") != want || len(r.Robots) != 0 || r.UnattributedRecords != 1 ||
		row(t, r, "unattributed", "", "pep_gate").Source != "sealed" || !hasErr(r.Errors, "robot component without robot_id: 1") {
		t.Fatalf("7b: %v robots=%v unatt=%d errors=%v", keys(r), r.Robots, r.UnattributedRecords, r.Errors)
	}
	// c: one robot plus an unattributed gate record of another build
	bb, sb = fleetChain(t, []fleetRec{{msT, gate("robot-01", "0.2.10", "-")}, {msT, agent("robot-01", "0.2.10")}, {msT, gate("-", "0.1", "-")}})
	r = v2(t, bb, sb)
	want = "shared:/issuer,shared:/telemetryd,robot:robot-01/pep_gate,robot:robot-01/robot_agent,robot:robot-01/permit_mirror,unattributed:/pep_gate"
	if strings.Join(keys(r), ",") != want || strings.Join(r.Robots, ",") != "robot-01" ||
		!strings.Contains(row(t, r, "robot", "robot-01", "pep_gate").BuildInfo, ":0.2.10:") ||
		!strings.Contains(row(t, r, "unattributed", "", "pep_gate").BuildInfo, ":0.1:") {
		t.Fatalf("7c: %v robots=%v", keys(r), r.Robots)
	}
	// d: two robots plus an unattributed agent record
	bb, sb = fleetChain(t, []fleetRec{{msT, gate("robot-01", "0.2.10", "-")}, {msT, gate("robot-02", "0.2.9", "-")}, {msT, agent("-", "0.1")}})
	r = v2(t, bb, sb)
	if strings.Join(r.Robots, ",") != "robot-01,robot-02" || r.UnattributedRecords != 1 {
		t.Fatalf("7d robots=%v unatt=%d", r.Robots, r.UnattributedRecords)
	}
	row(t, r, "unattributed", "", "robot_agent")
}

func hasErr(errs []string, s string) bool {
	for _, e := range errs {
		if e == s {
			return true
		}
	}
	return false
}

// baselineCase is a chain and request whose response before the change was
// saved under testdata/s0_baseline; the temporary SBOM directory is written
// there as SBOM_DIR.
type baselineCase struct {
	name  string
	recs  []fleetRec
	query string
	sbom  map[string]string
}

func baselineCases() []baselineCase {
	return []baselineCase{
		{"one_robot_noarg", []fleetRec{{msT, issuerSelf()}, {msT + 1, gate("robot-01", "0.2.10", "-")}, {msT + 2, agent("robot-01", "0.2.10")}}, "", nil},
		{"sw01_shape_noarg", []fleetRec{{1000, gate("-", "0.1", "SBOMSHA")}}, "", map[string]string{"pep_gate.cdx.json": `{"bomFormat":"CycloneDX"}`}},
		{"two_robots_noarg", []fleetRec{{msT, gate("robot-01", "0.2.10", "-")}, {msT + 1, gate("robot-02", "0.2.9", "-")}}, "", nil},
		{"empty_noarg", nil, "", nil},
	}
}

func runBaseline(t *testing.T, c baselineCase, query string) []byte {
	t.Helper()
	recs := c.recs
	bb, sb := fleetChain(t, nil)
	sha := ""
	for name, body := range c.sbom {
		sha = writeSBOM(t, sb, name, body)
	}
	if len(recs) > 0 {
		var fixed []fleetRec
		for _, r := range recs {
			p := map[string]any{}
			for k, v := range r.payload {
				if s, ok := v.(string); ok {
					v = strings.ReplaceAll(s, "SBOMSHA", sha)
				}
				p[k] = v
			}
			fixed = append(fixed, fleetRec{r.ms, p})
		}
		bb, _ = fleetChainInto(t, fixed, sb)
	}
	_, body := call(t, bb, sb, "GET", query)
	return bytes.ReplaceAll(body, []byte(sb), []byte("SBOM_DIR"))
}

// fleetChainInto writes a chain next to an existing SBOM directory.
func fleetChainInto(t *testing.T, recs []fleetRec, sbomDir string) (string, string) {
	bb, _ := fleetChain(t, recs)
	return bb, sbomDir
}

// TestS0_WriteBaseline captures the pre-change responses. Run once on the old
// code with PAIL_S0_WRITE_BASELINE=1; never on the new code.
func TestS0_WriteBaseline(t *testing.T) {
	if os.Getenv("PAIL_S0_WRITE_BASELINE") != "1" {
		t.Skip("baseline capture only (PAIL_S0_WRITE_BASELINE=1)")
	}
	_ = os.MkdirAll("testdata/s0_baseline", 0o755)
	for _, c := range baselineCases() {
		if err := os.WriteFile(filepath.Join("testdata/s0_baseline", c.name+".json"), runBaseline(t, c, c.query), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestS0_4a_OldResponseUnchanged(t *testing.T) {
	for _, c := range baselineCases() {
		if c.name == "two_robots_noarg" {
			continue // ambiguous fleet: 4b
		}
		want, err := os.ReadFile(filepath.Join("testdata/s0_baseline", c.name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{"", "?v=1"} {
			if got := runBaseline(t, c, q); !bytes.Equal(got, want) {
				t.Fatalf("%s%s differs from the pre-change response:\n got %s\nwant %s", c.name, q, got, want)
			}
		}
	}
}

func TestS0_4b_OldResponseFlagsAMixedFleet(t *testing.T) {
	for _, tc := range []struct {
		recs         []fleetRec
		robots, unat float64
	}{
		{[]fleetRec{{msT, gate("robot-01", "0.2.10", "-")}, {msT, gate("robot-02", "0.2.9", "-")}}, 2, 0},
		{[]fleetRec{{msT, gate("robot-01", "0.2.10", "-")}, {msT, agent("robot-01", "0.2.10")}, {msT, gate("-", "0.1", "-")}}, 1, 1},
	} {
		bb, sb := fleetChain(t, tc.recs)
		_, body := call(t, bb, sb, "GET", "")
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		if m["ambiguous_fleet"] != true || m["fleet_robots"] != tc.robots || m["unattributed_records"] != tc.unat || m["version"] != float64(1) {
			t.Fatalf("mixed fleet header: %s", body)
		}
	}
	// the pre-change two-robot response differs only by those three fields
	want, _ := os.ReadFile("testdata/s0_baseline/two_robots_noarg.json")
	var w, g map[string]any
	_ = json.Unmarshal(want, &w)
	_ = json.Unmarshal(runBaseline(t, baselineCases()[2], ""), &g)
	delete(g, "ambiguous_fleet")
	delete(g, "fleet_robots")
	delete(g, "unattributed_records")
	a, _ := json.Marshal(w)
	b, _ := json.Marshal(g)
	if !bytes.Equal(a, b) {
		t.Fatalf("two-robot v1 changed beyond the header:\n%s\n%s", a, b)
	}
}

func TestS0_4c_VersionParameter(t *testing.T) {
	bb, sb := fleetChain(t, []fleetRec{{msT, gate("robot-01", "0.2.10", "-")}})
	for _, q := range []string{"?v=", "?v=1&v=2", "?v=2&v=2", "?v=3", "?v=x"} {
		if code, _ := call(t, bb, sb, "GET", q); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", q, code)
		}
	}
	if code, body := call(t, bb, sb, "HEAD", "?v=2"); code != http.StatusOK || len(body) != 0 {
		t.Errorf("HEAD v2: %d %q", code, body)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	for _, q := range []string{"?v=1", "?v=2"} {
		code, body := call(t, missing, sb, "GET", q)
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		want := float64(1)
		if q == "?v=2" {
			want = 2
		}
		if code != http.StatusServiceUnavailable || m["source"] != "unreadable" || m["version"] != want {
			t.Errorf("%s unreadable: %d %s", q, code, body)
		}
	}
}

func TestS0_5_ContentAddressedSBOM(t *testing.T) {
	bodyA, bodyB := `{"bomFormat":"CycloneDX","n":"A"}`, `{"bomFormat":"CycloneDX","n":"B"}`
	sumA, sumB := sha256.Sum256([]byte(bodyA)), sha256.Sum256([]byte(bodyB))
	hA, hB := hex.EncodeToString(sumA[:]), hex.EncodeToString(sumB[:])
	recs := []fleetRec{{msT, gate("robot-01", "0.2.10", hA)}, {msT, gate("robot-02", "0.2.9", hB)}}
	bb, sb := fleetChain(t, recs)
	writeSBOM(t, sb, hA+".cdx.json", bodyA)
	writeSBOM(t, sb, hB+".cdx.json", bodyB)
	writeSBOM(t, sb, "pep_gate.cdx.json", bodyA) // the old name holds A
	r := v2(t, bb, sb)
	r1, r2 := row(t, r, "robot", "robot-01", "pep_gate"), row(t, r, "robot", "robot-02", "pep_gate")
	if r1.SBOM.State != "present" || r1.SBOM.File != hA+".cdx.json" || r2.SBOM.State != "present" || r2.SBOM.File != hB+".cdx.json" {
		t.Fatalf("content-addressed: %+v %+v", r1.SBOM, r2.SBOM)
	}
	// a corrupt content-addressed file never falls back to the matching old file
	writeSBOM(t, sb, hA+".cdx.json", `{"tampered":true}`)
	r1 = row(t, v2(t, bb, sb), "robot", "robot-01", "pep_gate")
	if r1.SBOM.State != "hash_mismatch" || r1.SBOM.Note != "content_addressed_corrupt" || r1.SBOM.File != hA+".cdx.json" {
		t.Fatalf("corrupt: %+v", r1.SBOM)
	}
	// without content-addressed files the old name decides
	_ = os.Remove(filepath.Join(sb, hA+".cdx.json"))
	_ = os.Remove(filepath.Join(sb, hB+".cdx.json"))
	r = v2(t, bb, sb)
	r1, r2 = row(t, r, "robot", "robot-01", "pep_gate"), row(t, r, "robot", "robot-02", "pep_gate")
	if r1.SBOM.State != "present" || r2.SBOM.State != "hash_mismatch" || r1.SBOM.File != "pep_gate.cdx.json" {
		t.Fatalf("legacy fallback: %+v %+v", r1.SBOM, r2.SBOM)
	}
}

func TestS0_6_OrderAndLastRecord(t *testing.T) {
	a := []fleetRec{{msT, gate("robot-02", "0.2.9", "-")}, {msT, issuerSelf()}, {msT, gate("robot-01", "0.2.10", "-")}, {msT, agent("robot-01", "1")}}
	b := []fleetRec{{msT, agent("robot-01", "1")}, {msT, gate("robot-01", "0.2.10", "-")}, {msT, issuerSelf()}, {msT, gate("robot-02", "0.2.9", "-")}}
	bbA, sbA := fleetChain(t, a)
	bbB, sbB := fleetChain(t, b)
	ka, kb := keys(v2(t, bbA, sbA)), keys(v2(t, bbB, sbB))
	want := "shared:/issuer,shared:/telemetryd,robot:robot-01/pep_gate,robot:robot-01/robot_agent,robot:robot-01/permit_mirror,robot:robot-02/pep_gate,robot:robot-02/robot_agent,robot:robot-02/permit_mirror"
	if strings.Join(ka, ",") != want || strings.Join(kb, ",") != want {
		t.Fatalf("row order:\n%v\n%v", ka, kb)
	}
	_, x := call(t, bbA, sbA, "GET", "?v=2")
	_, y := call(t, bbA, sbA, "GET", "?v=2")
	if !bytes.Equal(x, y) {
		t.Fatal("same input, different bytes")
	}
	// the same key twice at the same time: chain order decides
	bb, sb := fleetChain(t, []fleetRec{{msT, gate("robot-01", "old", "-")}, {msT, gate("robot-01", "new", "-")}})
	if r := row(t, v2(t, bb, sb), "robot", "robot-01", "pep_gate"); !strings.Contains(r.BuildInfo, ":new:") {
		t.Fatalf("last in chain must win: %s", r.BuildInfo)
	}
	bb, sb = fleetChain(t, []fleetRec{{msT, gate("robot-01", "new", "-")}, {msT, gate("robot-01", "old", "-")}})
	if r := row(t, v2(t, bb, sb), "robot", "robot-01", "pep_gate"); !strings.Contains(r.BuildInfo, ":old:") {
		t.Fatalf("reversed order must flip the value: %s", r.BuildInfo)
	}
}

// T-S0-8 (example and G-EUC-02 text) is tests/contract/test_s0_software_fleet.py:
// the example and tests/GUARANTEES.yaml are not part of the public bundle.
