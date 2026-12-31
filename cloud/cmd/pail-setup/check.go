// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// `check`: judge the placed configuration and the running services line by line (CK-1 to CK-8). --offline checks the
// configuration only: the lines that need running services are skipped and named.

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/glowfly/pail/services/internal/crypto"
)

const checkUsage = `usage: pail-setup check [--offline] [--wait SECONDS]

Judges the installed configuration and the services, one line per check (CK-1 to CK-8): PASS, WARN, FAIL or SKIP.
Exit 0 when no line fails, 1 otherwise.

options:
  --offline        check the configuration only; the lines that need running services are skipped
  --wait SECONDS   how long to wait for the gate to report ready (default 30)
`

const (
	certWarnBefore = 7 * 24 * time.Hour
	gatePreflight  = "PAIL PREFLIGHT: profile=production OK (S1,S2,S3) enclave=/pep_gate"
	bridgePrefl    = "PAIL PREFLIGHT: profile=production OK (S1,S2,S3) enclave=/motion_bridge"
	testJournalMk  = "-- start --"
)

var trustLoaded = regexp.MustCompile(`PAIL_GATE_TRUST loaded .*\bkeys=(\d+)`)

type checkLine struct{ id, verdict, text string }

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var offline bool
	var wait int
	var root, testJournal string
	fs.BoolVar(&offline, "offline", false, "")
	fs.IntVar(&wait, "wait", 30, "")
	fs.StringVar(&root, "root", "", "")
	fs.StringVar(&testJournal, "test-journal", "", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, checkUsage)
			return exitOK
		}
		fmt.Fprintf(stderr, "pail-setup check: %v\n%s", err, checkUsage)
		return exitUsageC
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	bad := func(format string, a ...interface{}) int {
		fmt.Fprintf(stderr, "pail-setup check: "+format+"\n%s", append(a, checkUsage)...)
		return exitUsageC
	}
	switch {
	case fs.NArg() != 0:
		return bad("unexpected argument %q", fs.Arg(0))
	case wait < 0:
		return bad("--wait must not be negative")
	case set["test-journal"] && root == "":
		return bad("unknown option --test-journal")
	case set["root"] && root == "":
		return bad("--root needs a folder")
	case set["root"] && isRealRoot(root):
		return bad("--root %s is the real root; run without --root on this system", root)
	}
	s := &system{root: root, stdout: stdout}
	if s.root == "" && os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "pail-setup check: run as root")
		return exitFailure
	}
	etc := s.at("/etc/pail")
	gate := readEnvFile(filepath.Join(etc, "gate.env"))
	switch {
	case gate == nil:
		fmt.Fprintln(stderr, "pail-setup check: not installed (no /etc/pail/gate.env); run pail-setup install")
		return exitFailure
	case gate["PAIL_PROFILE"] != "production":
		fmt.Fprintf(stderr, "pail-setup check: the %s profile is installed; check judges the production profile\n", gate["PAIL_PROFILE"])
		return exitFailure
	}
	now := time.Now()
	// to-do row 130: an observe robot says so before anything else, and its bridge is expected to have stood down
	observe := policyObserve(filepath.Join(etc, "policy.yaml"))
	if observe {
		fmt.Fprintln(stdout, observeBanner)
	}
	var lines []checkLine
	add := func(id, verdict, format string, a ...interface{}) {
		lines = append(lines, checkLine{id, verdict, fmt.Sprintf(format, a...)})
	}

	// CK-1: the install checks on the placed configuration
	if r := checkPlaced(s, etc, gate, now); r != nil {
		add("CK-1", "FAIL", "%s %s", r.id, r.msg)
	} else {
		add("CK-1", "PASS", "the placed configuration passes SC-1 to SC-10 and SC-13")
	}

	// CK-2 to CK-5: running services and the journal of their current start
	var j map[string][]string
	switch {
	case offline:
		for _, id := range []string{"CK-2", "CK-3", "CK-4", "CK-5"} {
			add(id, "SKIP", "services not checked (--offline)")
		}
	default:
		if s.root != "" {
			add("CK-2", "SKIP", "services not queried (--root)")
		} else {
			id, verdict, text := judgeServices(observe, serviceActive)
			add(id, verdict, "%s", text)
		}
		if s.root != "" && testJournal == "" {
			for _, id := range []string{"CK-3", "CK-4", "CK-5"} {
				add(id, "SKIP", "journal not read (--root)")
			}
			break
		}
		deadline := now.Add(time.Duration(wait) * time.Second)
		for {
			j = map[string][]string{}
			for _, unit := range stopOrder {
				j[unit] = currentStart(s, unit, testJournal)
			}
			if hasLine(j["pail-gate.service"], "PAIL_GATE_READY") || !time.Now().Before(deadline) {
				break
			}
			time.Sleep(time.Second)
		}
		id3, verdict3, text3 := judgeGate(j["pail-gate.service"])
		if verdict3 == "PASS" {
			if ok, word := judgeGateWord(observe, j["pail-gate.service"], allowedReaders(etc)); !ok {
				verdict3, text3 = "FAIL", word
			} else if word != "" {
				text3 += "; " + word
			}
		}
		add(id3, verdict3, "%s", text3)
		id4, verdict4, text4 := judgeBridge(observe, j[bridgeUnit])
		add(id4, verdict4, "%s", text4)
		add(judgeLinks(j["pail-gate.service"], j["pail-robot-agent.service"]))
	}

	// CK-6: remaining periods
	add(judgePeriods(s, etc, gate, now))

	// CK-7: the agent listens on the loopback only
	switch {
	case offline:
		add("CK-7", "SKIP", "services not checked (--offline)")
	case s.root != "":
		add("CK-7", "SKIP", "listening sockets not queried (--root)")
	default:
		add(judgeListen())
	}

	// CK-8: the unit that waits for the clock
	v8, t8 := clockCheck(s)
	add("CK-8", v8, "%s", t8)

	counts := map[string]int{}
	for _, l := range lines {
		fmt.Fprintf(stdout, "%s %s %s\n", l.id, l.verdict, l.text)
		counts[l.verdict]++
	}
	summary := fmt.Sprintf("%d passed, %d warned, %d failed, %d skipped", counts["PASS"], counts["WARN"], counts["FAIL"], counts["SKIP"])
	if offline {
		fmt.Fprintf(stdout, "OFFLINE CHECK: %s (services not checked)\n", summary)
	} else {
		fmt.Fprintf(stdout, "CHECK: %s\n", summary)
	}
	if counts["FAIL"] > 0 {
		return exitFailure
	}
	return exitOK
}

// checkPlaced runs the install checks that apply to a placed configuration on /etc/pail, with the bundle in the
// keyring place and the values the installation was made with.
func checkPlaced(s *system, etc string, gate map[string]string, now time.Time) *refused {
	ros := readEnvFile(filepath.Join(etc, "ros.env"))
	domain, err := strconv.Atoi(ros["ROS_DOMAIN_ID"])
	if err != nil {
		return refuse("SC-13", "ros.env has no ROS_DOMAIN_ID")
	}
	limit, err := strconv.ParseInt(gate["PAIL_KEYRING_MAX_LIFETIME_SEC"], 10, 64)
	if err != nil || limit <= 0 {
		return refuse("SC-7", "gate.env has no PAIL_KEYRING_MAX_LIFETIME_SEC")
	}
	o := &installOptions{robotID: gate["PAIL_ROBOT_ID"], robotClass: gate["PAIL_ROBOT_CLASS"], domain: domain, maxLifetime: limit}
	keyring := s.at("/var/lib/pail/keyring")
	c := &checkContext{o: o, staged: etc, etc: etc, keyring: keyring, now: now, placed: true,
		bundleAt: filepath.Join(keyring, bundleFile)}
	out := &checked{}
	for _, step := range []func(*checked) *refused{c.sc4, c.sc1, c.sc2, c.sc3, c.sc5, c.sc6, c.sc7, c.sc8, c.sc9, c.sc10, c.sc13} {
		if r := step(out); r != nil {
			return r
		}
	}
	return nil
}

// currentStart is the journal of the unit's current start: on a system by its invocation id; under --root from the
// test journal file (the lines after the last "-- start --").
func currentStart(s *system, unit, testJournal string) []string {
	if s.root != "" {
		b, err := os.ReadFile(filepath.Join(testJournal, unit+".log"))
		if err != nil {
			return nil
		}
		all := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		for i := len(all) - 1; i >= 0; i-- {
			if all[i] == testJournalMk {
				return all[i+1:]
			}
		}
		return all
	}
	id, _ := exec.Command("systemctl", "show", "-p", "InvocationID", "--value", unit).Output()
	inv := strings.TrimSpace(string(id))
	if inv == "" {
		return nil
	}
	out, _ := exec.Command("journalctl", "--no-pager", "-o", "cat", "_SYSTEMD_INVOCATION_ID="+inv).Output()
	return strings.Split(string(out), "\n")
}

func hasLine(lines []string, part string) bool {
	for _, l := range lines {
		if strings.Contains(l, part) {
			return true
		}
	}
	return false
}

func judgeGate(lines []string) (string, string, string) {
	var missing []string
	if !hasLine(lines, gatePreflight) {
		missing = append(missing, "the start-up check line")
	}
	if !hasLine(lines, "PAIL PREFLIGHT: S33 OK") {
		missing = append(missing, "the skill registry line (S33 OK)")
	}
	if !hasLine(lines, "PAIL_GATE_READY") {
		missing = append(missing, "PAIL_GATE_READY")
	}
	trust := ""
	for _, l := range lines {
		if strings.Contains(l, "PAIL_GATE_TRUST loaded ") {
			trust = l
		}
	}
	if m := trustLoaded.FindStringSubmatch(trust); m == nil {
		missing = append(missing, "the PAIL_GATE_TRUST loaded line")
	} else if n, _ := strconv.Atoi(m[1]); n < 1 || strings.Contains(trust, " reason=") {
		missing = append(missing, "trust keys: "+strings.TrimSpace(trust[strings.Index(trust, "PAIL_GATE_TRUST"):]))
	}
	if len(missing) > 0 {
		msg := "this start of pail-gate.service lacks: " + strings.Join(missing, "; ")
		// the last refusal line of this start says why the gate is down
		refusal := ""
		for _, l := range lines {
			if i := strings.Index(l, "PAIL PREFLIGHT FAIL:"); i >= 0 {
				refusal = strings.TrimSpace(l[i:])
			} else if i := strings.Index(l, "PAIL STARTUP REFUSED:"); i >= 0 {
				refusal = strings.TrimSpace(l[i:])
			}
		}
		if refusal != "" {
			msg += "; the gate refused: " + refusal
		}
		return "CK-3", "FAIL", msg
	}
	return "CK-3", "PASS", "the gate passed its start-up checks, loaded its trust keys and is ready"
}

func judgeLinks(gate, agent []string) (string, string, string) {
	var bad []string
	switch {
	case hasLine(gate, "PAIL_TOKEN_TRANSPORT: startup connected=true"):
	case hasLine(gate, "PAIL_TOKEN_TRANSPORT: startup connected=false"):
		bad = append(bad, "the gate did not reach the agent when the gate started (measured once, when the gate started; restart pail-gate.service after the agent is up)")
	default:
		bad = append(bad, "the gate logged no connection result when the gate started")
	}
	if !hasLine(agent, "robot-agent: beacon stream connected") {
		bad = append(bad, "the agent has not reached the Issuer in this start (no \"beacon stream connected\" line)")
	}
	if len(bad) > 0 {
		return "CK-5", "FAIL", strings.Join(bad, "; ")
	}
	return "CK-5", "PASS", "the gate reached the agent when the gate started; the agent reached the Issuer"
}

func judgePeriods(s *system, etc string, gate map[string]string, now time.Time) (string, string, string) {
	agent := readEnvFile(filepath.Join(etc, "agent.env"))
	verdict := "PASS"
	var notes []string
	worse := func(v string) {
		if v == "FAIL" || (v == "WARN" && verdict == "PASS") {
			verdict = v
		}
	}
	for _, c := range []struct{ name, path string }{{"CA", gate["PAIL_GRPC_CA"]}, {"client", gate["PAIL_GRPC_CERT"]}, {"server", agent["PAIL_GRPC_CERT"]}} {
		cert, _, err := readCert(s.at(c.path))
		switch {
		case err != nil:
			worse("FAIL")
			notes = append(notes, fmt.Sprintf("%s certificate does not read", c.name))
		case !now.Before(cert.NotAfter):
			worse("FAIL")
			notes = append(notes, fmt.Sprintf("%s certificate expired", c.name))
		case cert.NotAfter.Sub(now) < certWarnBefore:
			worse("WARN")
			notes = append(notes, fmt.Sprintf("%s certificate expires in %s", c.name, left(cert.NotAfter)))
		}
	}
	pubText, err := os.ReadFile(s.at(gate["PAIL_ROOT_PUBKEY_FILE"]))
	pub, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(pubText)))
	raw, rerr := readRegularNoFollow(s.at(gate["PAIL_KEYRING_BUNDLE"]))
	var p *crypto.BundlePayload
	if err == nil && rerr == nil && len(pub) == ed25519.PublicKeySize {
		p, _, err = crypto.VerifyBundle(raw, ed25519.PublicKey(pub))
	}
	switch {
	case p == nil || err != nil || rerr != nil:
		worse("FAIL")
		notes = append(notes, "the keyring bundle does not read or does not verify")
	default:
		exp, issued := time.Unix(p.ExpiresAtUnix, 0), time.Unix(p.IssuedAtUnix, 0)
		switch {
		case !now.Before(exp):
			worse("FAIL")
			notes = append(notes, "the keyring bundle expired")
		case exp.Sub(now) < exp.Sub(issued)/4:
			worse("WARN")
			notes = append(notes, fmt.Sprintf("the keyring bundle has under a quarter of its lifetime left (%s)", left(exp)))
		}
	}
	if len(notes) == 0 {
		return "CK-6", "PASS", "certificates and the keyring bundle are within their periods"
	}
	return "CK-6", verdict, strings.Join(notes, "; ")
}

func judgeListen() (string, string, string) {
	out, err := exec.Command("ss", "-H", "-ltn", "sport = :50051").Output()
	if err != nil {
		return "CK-7", "FAIL", fmt.Sprintf("ss: %v", err)
	}
	var addrs []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if f := strings.Fields(l); len(f) >= 4 {
			addrs = append(addrs, f[3])
		}
	}
	if len(addrs) == 0 {
		return "CK-7", "FAIL", "nothing listens on port 50051"
	}
	for _, a := range addrs {
		if !strings.HasPrefix(a, "127.0.0.1:") && !strings.HasPrefix(a, "[::1]:") {
			return "CK-7", "FAIL", "port 50051 listens on " + strings.Join(addrs, ", ") + ", not on the loopback only"
		}
	}
	return "CK-7", "PASS", "the agent listens on " + strings.Join(addrs, ", ")
}
