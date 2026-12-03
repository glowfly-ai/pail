// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package operator

import (
	"crypto/ed25519"
	"errors"
	"reflect"
	"testing"
	"time"
)

// Robot-scoped safe stop: a forgery-class report stops the robot that reported it and nobody else. The
// issuer-wide stop stays for what cannot be scoped (a report with no robot name, the issuer unable to write
// its own record) and for a revoked issuer key. An Unlock releases the robot it names.

func allowed(g *Guard, robot string) (bool, State) {
	ok, st, _ := g.IssuanceAllowedFor(robot)
	return ok, st
}

func robotState(g *Guard, robot string) State {
	_, st, _ := g.IssuanceAllowedFor(robot)
	return st
}

func wantHeld(t *testing.T, g *Guard, robot string, st State, scope string) {
	t.Helper()
	if ok, gotSt, gotScope := g.IssuanceAllowedFor(robot); ok || gotSt != st || gotScope != scope {
		t.Fatalf("%s: allowed=%v state=%v scope=%q, want refused %v/%q", robot, ok, gotSt, gotScope, st, scope)
	}
}

func wantFree(t *testing.T, g *Guard, robot string) {
	t.Helper()
	if ok, st, scope := g.IssuanceAllowedFor(robot); !ok || st != StateNormal || scope != "" {
		t.Fatalf("%s: allowed=%v state=%v scope=%q, want allowed", robot, ok, st, scope)
	}
}

func unlockAs(t *testing.T, g *Guard, priv ed25519.PrivateKey, robot, label string) (string, string, error) {
	t.Helper()
	n := okNonce(label)
	ms, sig := signUnlock(t, priv, robot, n)
	return g.UnlockEffect(robot, ms, n, sig, "op-key-1")
}

// G1, G2
func TestRobotStop_ForgeryStopsTheReportingRobotOnly(t *testing.T) {
	g, _ := newTestGuard(t)
	if scope, tr := g.OnForgery("ERR_BAD_TOKEN", "robot-R"); scope != StopRobot || !tr {
		t.Fatalf("scope=%q transitioned=%v, want robot/true", scope, tr)
	}
	wantHeld(t, g, "robot-R", StateSafeStop, StopRobot)
	wantFree(t, g, "robot-S")
	if g.State() != StateNormal {
		t.Fatalf("issuer state=%v, want NORMAL: one robot's report is not an issuer-wide stop", g.State())
	}
	if scope, tr := g.OnForgery("ERR_TAMPERED", "robot-R"); scope != StopRobot || tr {
		t.Fatalf("second report: scope=%q transitioned=%v, want robot/false", scope, tr)
	}
	if g.ForgeryCount() != 2 {
		t.Fatalf("forgery count=%d, want 2", g.ForgeryCount())
	}
}

// G3
func TestRobotStop_UnnamedForgeryStopsTheIssuer(t *testing.T) {
	g, _ := newTestGuard(t)
	if scope, tr := g.OnForgery("ERR_BAD_TOKEN", ""); scope != StopIssuer || !tr {
		t.Fatalf("scope=%q transitioned=%v, want issuer/true", scope, tr)
	}
	if g.State() != StateSafeStop {
		t.Fatalf("issuer state=%v, want SAFE_STOP", g.State())
	}
	wantHeld(t, g, "robot-R", StateSafeStop, StopIssuer)
	wantHeld(t, g, "robot-S", StateSafeStop, StopIssuer)
}

// G4
func TestRobotStop_ForcedStopIsIssuerWide(t *testing.T) {
	g, _ := newTestGuard(t)
	g.ForceSafeStop("journal append failed")
	wantHeld(t, g, "robot-R", StateSafeStop, StopIssuer)
	wantHeld(t, g, "robot-S", StateSafeStop, StopIssuer)
	if got := g.StoppedRobots(); len(got) != 0 {
		t.Fatalf("stopped robots=%v, want none: a forced stop names no robot", got)
	}
}

// G5
func TestRobotStop_OtherReasonsStopNobody(t *testing.T) {
	g, _ := newTestGuard(t)
	for _, reason := range []string{"ERR_TOKEN_CONSUMED", "ERR_NO_TOKEN", "ERR_EXPIRED", "ERR_ISSUER_UNREACHABLE"} {
		if scope, tr := g.OnForgery(reason, "robot-R"); scope != "" || tr {
			t.Fatalf("%s: scope=%q transitioned=%v, want nothing", reason, scope, tr)
		}
	}
	wantFree(t, g, "robot-R")
	if g.ForgeryCount() != 0 {
		t.Fatalf("forgery count=%d, want 0", g.ForgeryCount())
	}
}

// G6
func TestRobotStop_FullSetFallsBackToTheIssuerWideStop(t *testing.T) {
	g, _ := newTestGuard(t)
	g.maxStopped = 2
	g.OnForgery("ERR_BAD_TOKEN", "robot-1")
	g.OnForgery("ERR_BAD_TOKEN", "robot-2")
	if g.State() != StateNormal {
		t.Fatalf("precondition: two robots fit, issuer state=%v", g.State())
	}
	if scope, tr := g.OnForgery("ERR_BAD_TOKEN", "robot-3"); scope != StopIssuer || !tr {
		t.Fatalf("third robot: scope=%q transitioned=%v, want issuer/true", scope, tr)
	}
	wantHeld(t, g, "robot-9", StateSafeStop, StopIssuer)
	// a robot already in the set is still just counted
	if scope, tr := g.OnForgery("ERR_BAD_TOKEN", "robot-1"); scope != StopRobot || tr {
		t.Fatalf("known robot at the bound: scope=%q transitioned=%v, want robot/false", scope, tr)
	}
}

// G7
func TestRobotStop_UnlockReleasesTheNamedRobotOnly(t *testing.T) {
	g, priv := newTestGuard(t)
	g.OnForgery("ERR_BAD_TOKEN", "robot-R")
	g.OnForgery("ERR_BAD_TOKEN", "robot-T")
	v, eff, err := unlockAs(t, g, priv, "robot-R", "g7")
	if err != nil || v != ScopeMatched || eff != EffectRobot {
		t.Fatalf("verdict=%q effect=%q err=%v, want matched/robot", v, eff, err)
	}
	wantFree(t, g, "robot-R")
	wantHeld(t, g, "robot-T", StateSafeStop, StopRobot)
	if got := g.StoppedRobots(); !reflect.DeepEqual(got, []string{"robot-T"}) {
		t.Fatalf("stopped robots=%v, want [robot-T]", got)
	}
}

// G8
func TestRobotStop_UnlockOfAnUnstoppedRobotClearsTheIssuerWideStopOnly(t *testing.T) {
	g, priv := newTestGuard(t)
	g.OnForgery("ERR_BAD_TOKEN", "robot-R")
	g.ForceSafeStop("journal append failed")
	v, eff, err := unlockAs(t, g, priv, "robot-S", "g8")
	if err != nil || v != ScopeNoRecord || eff != EffectIssuer {
		t.Fatalf("verdict=%q effect=%q err=%v, want no_scope_recorded/issuer", v, eff, err)
	}
	if g.State() != StateNormal {
		t.Fatalf("issuer state=%v, want NORMAL", g.State())
	}
	wantFree(t, g, "robot-S")
	wantHeld(t, g, "robot-R", StateSafeStop, StopRobot)
}

// G9
func TestRobotStop_UnlockNamingAnotherRobotIsRefused(t *testing.T) {
	g, priv := newTestGuard(t)
	g.OnForgery("ERR_BAD_TOKEN", "robot-R")
	v, eff, err := unlockAs(t, g, priv, "robot-S", "g9")
	if !errors.Is(err, ErrScopeMismatch) || v != ScopeMismatch || eff != "" {
		t.Fatalf("verdict=%q effect=%q err=%v, want mismatch refused", v, eff, err)
	}
	wantHeld(t, g, "robot-R", StateSafeStop, StopRobot)
}

// G10
func TestRobotStop_UnlockWithNothingStoppedChangesNothing(t *testing.T) {
	g, priv := newTestGuard(t)
	v, eff, err := unlockAs(t, g, priv, "robot-1", "g10")
	if err != nil || v != ScopeNoRecord || eff != EffectNone {
		t.Fatalf("verdict=%q effect=%q err=%v, want no_scope_recorded/none", v, eff, err)
	}
	wantFree(t, g, "robot-1")
}

// G11
func TestRobotStop_UnlockOfAStoppedRobotLeavesTheIssuerWideStop(t *testing.T) {
	g, priv := newTestGuard(t)
	g.OnForgery("ERR_BAD_TOKEN", "robot-R")
	g.ForceSafeStop("journal append failed")
	v, eff, err := unlockAs(t, g, priv, "robot-R", "g11")
	if err != nil || v != ScopeMatched || eff != EffectRobot {
		t.Fatalf("verdict=%q effect=%q err=%v, want matched/robot", v, eff, err)
	}
	if len(g.StoppedRobots()) != 0 {
		t.Fatalf("stopped robots=%v, want none", g.StoppedRobots())
	}
	wantHeld(t, g, "robot-R", StateSafeStop, StopIssuer)
}

// G12
func TestRobotStop_LockdownCoversEveryRobotAndIsNotUnlocked(t *testing.T) {
	g, priv := newTestGuard(t)
	now := time.Now().UnixMilli()
	nonce := okNonce("g12-revoke")
	sig := ed25519.Sign(priv, mustCanon(RevokeCanon("dev-key-1", now, nonce, "op-key-1")))
	if err := g.RevokeIssuerKey("dev-key-1", "dev-key-1", now, nonce, sig, "op-key-1"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, tr := g.OnForgery("ERR_BAD_TOKEN", "robot-R"); tr {
		t.Fatal("a report under LOCKDOWN must not report a transition")
	}
	wantHeld(t, g, "robot-R", StateLockdown, StopIssuer)
	wantHeld(t, g, "robot-S", StateLockdown, StopIssuer)
	if _, _, err := unlockAs(t, g, priv, "robot-R", "g12"); !errors.Is(err, ErrLockdown) {
		t.Fatalf("unlock under LOCKDOWN: err=%v, want ErrLockdown", err)
	}
	if g.State() != StateLockdown {
		t.Fatalf("issuer state=%v, want LOCKDOWN", g.State())
	}
}

// G13
func TestRobotStop_RestoreRobots(t *testing.T) {
	g, _ := newTestGuard(t)
	g.RestoreRobots([]string{"robot-T", "robot-R"})
	if got := g.StoppedRobots(); !reflect.DeepEqual(got, []string{"robot-R", "robot-T"}) {
		t.Fatalf("stopped robots=%v, want [robot-R robot-T]", got)
	}
	wantHeld(t, g, "robot-R", StateSafeStop, StopRobot)
	wantHeld(t, g, "robot-T", StateSafeStop, StopRobot)
	wantFree(t, g, "robot-S")
	if g.State() != StateNormal {
		t.Fatalf("issuer state=%v, want NORMAL", g.State())
	}
}

// G15 (review finding 1): a robot name an Unlock could never be signed for — the canon refuses a ':' in an
// identifier — must not become a stop nobody can release. It is treated as a report that names no robot.
func TestRobotStop_UnsignableNameIsNotARobotStop(t *testing.T) {
	g, priv := newTestGuard(t)
	if scope, tr := g.OnForgery("ERR_BAD_TOKEN", "ro:bot"); scope != StopIssuer || !tr {
		t.Fatalf("scope=%q transitioned=%v, want issuer/true", scope, tr)
	}
	if got := g.StoppedRobots(); len(got) != 0 {
		t.Fatalf("stopped robots=%v, want none: the name cannot be unlocked", got)
	}
	// and it can be released: the issuer-wide stop clears with an Unlock naming any signable robot
	if v, eff, err := unlockAs(t, g, priv, "robot-1", "g15"); err != nil || v != ScopeNoRecord || eff != EffectIssuer {
		t.Fatalf("verdict=%q effect=%q err=%v, want no_scope_recorded/issuer", v, eff, err)
	}
	wantFree(t, g, "robot-1")
}
