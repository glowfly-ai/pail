// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	agentpb "github.com/glowfly/pail/services/proto/agentv1"
	"google.golang.org/grpc"
)

// A relay that hands the agent whatever bytes the test chose, signed or not: the bytes a pull receives
// come from outside the robot.
type scriptedRelay struct {
	agentpb.AgentRelayClient
	bundle []byte
	err    error
}

func (r *scriptedRelay) GetKeyringBundle(context.Context, *agentpb.GetKeyringBundleRequest, ...grpc.CallOption) (*agentpb.GetKeyringBundleResponse, error) {
	if r.err != nil {
		return nil, r.err
	}
	return &agentpb.GetKeyringBundleResponse{Bundle: r.bundle}, nil
}

// pullLog runs one pull against the scripted relay and returns what the agent wrote to its log.
func pullLog(t *testing.T, relay *scriptedRelay) string {
	t.Helper()
	rootPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pullLogWithRoot(t, relay, rootPub)
}

// pullLogWithRoot is pullLog for a relay whose bundle is sealed by a root the test holds.
func pullLogWithRoot(t *testing.T, relay *scriptedRelay, rootPub ed25519.PublicKey) string {
	t.Helper()
	var out bytes.Buffer
	before, flags := log.Writer(), log.Flags()
	log.SetOutput(&out)
	log.SetFlags(log.LstdFlags)
	defer func() { log.SetOutput(before); log.SetFlags(flags) }()
	t.Setenv("PAIL_ROOT_PQ_PUBKEY_FILE", "")
	k := &keyringPuller{client: relay, robotID: "robot-1", rootPub: rootPub, destPath: filepath.Join(t.TempDir(), "keyring_bundle.json")}
	k.pullOnce()
	return out.String()
}

// BC-T11: an unsigned input with a member name of about one megabyte is refused with a short log line.
// Before the reason was cut, the whole name went into the log, once per poll.
func TestPullLogOfAHugeRefusalIsShort(t *testing.T) {
	name := strings.Repeat("A", 1048576-30)
	input := []byte(`{"schema_version":1,"` + name + `":1}`)
	if len(input) > 1048576 || len(input) < 1048000 {
		t.Fatalf("the input is %d bytes: it has to be just inside the size limit", len(input))
	}
	got := pullLog(t, &scriptedRelay{bundle: input})
	if strings.Count(got, "\n") != 1 {
		t.Fatalf("want one log line, got %d", strings.Count(got, "\n"))
	}
	if len(got) > 300 {
		t.Fatalf("the log line is %d bytes", len(got))
	}
	for _, want := range []string{"keyring pull: ", "pulled bundle rejected", "bytes in all", "keeping existing keyring"} {
		if !strings.Contains(got, want) {
			t.Errorf("the log line lacks %q: %.200s", want, got)
		}
	}
}

// BC-T11: text from the input cannot start a log line of its own.
func TestPullLogCannotBeForgedByTheInput(t *testing.T) {
	forged := "2026/12/15 00:00:00 keyring pull: gate applied v999"
	for name, input := range map[string][]byte{
		"line feed":       []byte(`{"schema_version":1,"x\n` + forged + `":1}`),
		"carriage return": []byte(`{"schema_version":1,"x\r` + forged + `":1}`),
		"raw line feed":   []byte("{\"schema_version\":1,\"x\n" + forged + "\":1}"),
	} {
		got := pullLog(t, &scriptedRelay{bundle: input})
		if strings.Count(got, "\n") != 1 || strings.Contains(got, "\r") {
			t.Errorf("%s: the refusal took %d lines: %q", name, strings.Count(got, "\n"), got)
		}
		for _, line := range strings.Split(strings.TrimRight(got, "\n"), "\n") {
			if strings.HasPrefix(line, forged) {
				t.Errorf("%s: a log line begins with text of the input", name)
			}
		}
		if !strings.Contains(got, "keeping existing keyring") {
			t.Errorf("%s: the refusal is not in the log: %q", name, got)
		}
	}
}

// BC-T11: a refusal whose text holds a raw line break. Before a signature is checked the decoders escape what
// they quote, so such text reaches the refusal line only from content the root signed: here a sealed bundle
// whose key name holds a line feed and whose public key is too short.
func TestPullLogOfASignedRefusalWithALineBreakIsOneLine(t *testing.T) {
	forged := "2026/12/15 00:00:00 keyring pull: gate applied v999"
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{"bundle_version": 3, "issued_at_unix": 1000, "expires_at_unix": future(),
		"keys": []map[string]string{{"key_id": "x\n" + forged, "role": "issuer", "ed25519_public_key_base64": "AAAA"}}})
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.StdEncoding.EncodeToString
	bundle, err := json.Marshal(map[string]any{"schema_version": 1, "root_key_id": "root-1", "payload_b64": enc(payload), "root_sig_b64": enc(ed25519.Sign(rootPriv, payload))})
	if err != nil {
		t.Fatal(err)
	}
	got := pullLogWithRoot(t, &scriptedRelay{bundle: bundle}, rootPub)
	if strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, "\n") {
		t.Fatalf("the refusal took %d lines: %q", strings.Count(got, "\n"), got)
	}
	for _, want := range []string{"keyring pull: ", "pubkey size 3", `x\n` + forged, "keeping existing keyring"} {
		if !strings.Contains(got, want) {
			t.Errorf("the log line lacks %q: %q", want, got)
		}
	}
}

// BC-T11: a failed fetch is logged through the same bound (the message of the error comes from the other end).
func TestPullLogOfAFailedFetchIsShort(t *testing.T) {
	got := pullLog(t, &scriptedRelay{err: errors.New("rpc error: " + strings.Repeat("B", 500000) + "\nkeyring pull: gate applied v999")})
	if strings.Count(got, "\n") != 1 || len(got) > 300 || !strings.Contains(got, "keyring pull: fetch failed: ") || !strings.Contains(got, "bytes in all") {
		t.Fatalf("fetch failure: %d bytes, %d lines: %.200q", len(got), strings.Count(got, "\n"), got)
	}
}

// BC-T11: line breaks in the text of a failed fetch, which arrives as the other end wrote it, stay inside the one
// log line. Here they stand in the first bytes, where a cut alone does not remove them.
func TestPullLogOfAFetchErrorWithLineBreaksIsOneLine(t *testing.T) {
	forged := "2026/12/15 00:00:00 keyring pull: gate applied v999"
	for name, text := range map[string]string{"line feed": "rpc error: x\n" + forged, "carriage return": "rpc error: x\r" + forged, "both": "x\r\n" + forged + "\n" + forged} {
		got := pullLog(t, &scriptedRelay{err: errors.New(text)})
		if strings.Count(got, "\n") != 1 || strings.Contains(got, "\r") || !strings.HasSuffix(got, "\n") {
			t.Errorf("%s: the failed fetch took %d lines: %q", name, strings.Count(got, "\n"), got)
		}
		for _, line := range strings.Split(strings.TrimRight(got, "\n"), "\n") {
			if strings.HasPrefix(line, forged) {
				t.Errorf("%s: a log line begins with text of the other end", name)
			}
		}
		if !strings.Contains(got, "keyring pull: fetch failed: ") || !strings.Contains(got, "gate applied v999") {
			t.Errorf("%s: the reason is not in the log line: %q", name, got)
		}
	}
}

// BC-T11: what the log shows for a reason, character by character.
func TestLogReasonEscapesExactly(t *testing.T) {
	for text, want := range map[string]string{
		"a\nb\rc":                  `"a\nb\rc"`,
		"tab\there":                `"tab\there"`,
		"nul\x00 esc\x1b":          `"nul\x00 esc\x1b"`,
		`quote " slash \`:          `"quote \" slash \\"`,
		"bad\xffbyte":              `"bad\xffbyte"`,
		"a\ufffdb":                 "\"a\ufffdb\"",                 // the character U+FFFD itself (three bytes) is a character, shown as it is, not a bad byte
		"\ud55c\uae00 text \u00e9": "\"\ud55c\uae00 text \u00e9\"", // two Hangul syllables and an accented letter: printable, shown as they are
		"line\u2028sep":            `"line\u2028sep"`,
		"":                         `""`,
	} {
		if got := logReason(errors.New(text)); got != want {
			t.Errorf("logReason(%q) = %s, want %s", text, got, want)
		}
	}
}

// BC-T11: an ordinary refusal stays readable, and a cut never splits a character.
func TestLogReasonShortAndCutAtACharacter(t *testing.T) {
	if got := logReason(errors.New("pulled bundle rejected: expired (now=5 >= expires_at=4)")); got != `"pulled bundle rejected: expired (now=5 >= expires_at=4)"` {
		t.Errorf("a short reason changed: %s", got)
	}
	for _, text := range []string{strings.Repeat("\uac00", 400), "a" + strings.Repeat("\uac00", 400), strings.Repeat("\x00", 900), strings.Repeat("\xff", 900), strings.Repeat(`"`, 900)} {
		got := logReason(errors.New(text))
		if !utf8.ValidString(got) || len(got) > 240 || strings.ContainsAny(got, "\n\r\x00") {
			t.Errorf("cut reason: valid=%v, %d bytes: %.60q", utf8.ValidString(got), len(got), got)
		}
		if !strings.HasSuffix(got, "bytes in all)") || !strings.Contains(got, "("+itoa(len(text))+" bytes in all)") {
			t.Errorf("the full length %d is not stated: %.80q", len(text), got[max(0, len(got)-40):])
		}
	}
}

func itoa(n int) string {
	var digits []byte
	for ; n > 0; n /= 10 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
	}
	return string(digits)
}
