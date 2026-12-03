// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

//! Process-wide state shared by all connections: connection counter, the robot-release record
//! learned from `hello`, the gate, the agent, the safety/evidence feeds and the PERMIT→BLOCK
//! transition tracker. `judge()` is contract ①→②; `handle()` is where every gate outcome —
//! from a command, a recheck tick, a step deadline or the safety feed — turns into a report
//! and, on the first refusal after a permit, one `robot.stop`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use duck_ipc_proto as proto;
use tokio::sync::{mpsc, watch};

use crate::agent::{Agent, TokenView, pb::pail::token::v1 as tokenv1};
use crate::classify::ActionClass;
use crate::skills::SkillTable;
use crate::evidence::EvidenceSnapshot;
use crate::gate::{Gate, Intent, Judgment, PermitTracker};
use crate::safety::SafetyState;

#[derive(Debug, Clone, Copy)]
pub struct Peer {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
}

/// What `hello` told us about the robot we sit in front of (LLD D8 — surfaced, not chained).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct RobotRelease {
    pub api_version: Option<u32>,
    pub daemon_version: Option<String>,
    /// `None` is honest: a non-CI build reports no revision (EVIDENCE_MD0 §6).
    pub revision: Option<String>,
}

/// The feeds the gate reads. Each is a `watch` so the relay always sees the newest value and
/// never blocks on a producer.
pub struct Feeds {
    pub token: watch::Receiver<TokenView>,
    pub safety: watch::Receiver<Option<SafetyState>>,
    pub evidence: watch::Receiver<Option<EvidenceSnapshot>>,
    /// Issuer-first (contract I-5): cleared by a failed report, set by a successful one.
    pub report_healthy: Arc<AtomicBool>,
}

pub struct Shared {
    /// Optional NDJSON decision log (`--gate-log`): one line per gate outcome handled, plus
    /// stop events. The adapter's counterpart of the ROS gate's `/pail/gate_state` topic —
    /// an observation surface for operators and the conformance harness, not a ledger (the
    /// ledger is the issuer's chain, fed by ReportDecision).
    gate_log: Mutex<Option<std::fs::File>>,
    conns: AtomicU64,
    release: Mutex<RobotRelease>,
    judged: AtomicU64,
    dropped: AtomicU64,
    reported: AtomicU64,
    pub gate: Arc<dyn Gate>,
    pub agent: Option<Arc<Agent>>,
    pub feeds: Feeds,
    /// LLD §3.1 skill name table — resolves `robot.do{skill}` to a class before the gate sees
    /// it. Unmapped stays `class: None` and the gate refuses it (`ERR_ACTION_UNMAPPED`).
    pub skills: SkillTable,
    tracker: Mutex<PermitTracker>,
    stop_tx: mpsc::Sender<()>,
    pub robot_id: String,
    /// One decision at a time: a gate call and the handling of what it returned (gate log, stop edge, report) are one
    /// step. The tick loop, the feed loop and one task per connection run on different threads; without this, a
    /// command could be handled between the tick loop's tick and the handling of that tick's step completion, and its
    /// refusal reached the issuer ahead of the completion it follows. Taken before the gate handle's own lock, never
    /// after it.
    decision: Mutex<()>,
}

impl Shared {
    pub fn new(
        gate: Arc<dyn Gate>,
        agent: Option<Arc<Agent>>,
        feeds: Feeds,
        stop_tx: mpsc::Sender<()>,
        robot_id: String,
        gate_log: Option<std::fs::File>,
        skills: SkillTable,
    ) -> Self {
        Self {
            gate_log: Mutex::new(gate_log),
            conns: AtomicU64::new(0),
            release: Mutex::new(RobotRelease::default()),
            judged: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            reported: AtomicU64::new(0),
            gate,
            agent,
            feeds,
            skills,
            tracker: Mutex::new(PermitTracker::default()),
            stop_tx,
            robot_id,
            decision: Mutex::new(()),
        }
    }

    pub fn next_conn(&self) -> u64 {
        self.conns.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn record_hello(&self, conn: u64, h: &proto::HelloResult) {
        let rec = RobotRelease {
            api_version: Some(h.api_version),
            daemon_version: h.daemon_version.as_ref().map(|v| v.to_string()),
            revision: h.revision.clone(),
        };
        tracing::info!(conn, ?rec, "robot release learned from hello");
        *self.release.lock().expect("release lock") = rec;
    }

    pub fn release(&self) -> RobotRelease {
        self.release.lock().expect("release lock").clone()
    }

    /// Contract ①→②: push the newest token view, hand the intent to the gate, obey the
    /// verdict. Returns `true` = forward the bytes.
    pub fn judge(&self, conn: u64, peer: &Peer, method: &str, class: Option<ActionClass>, skill: Option<&str>, linear_norm: f64, angular_norm: f64) -> bool {
        let n = self.judged.fetch_add(1, Ordering::Relaxed) + 1;
        // A named skill takes its class from the deployment's table (LLD §3.1); a name the
        // table does not carry keeps `None`, which the gate refuses — never a default class.
        let class = match (class, skill) {
            (None, Some(name)) => self.skills.class_of(name),
            (c, _) => c,
        };
        // SK-2: a named skill's envelope is what the robot said it drives (learned at
        // connect); the gate compares that, by name, against the token. Unknown skill or
        // nothing learned yet → empty map → the library derives from the norms (0,0).
        let measured = skill.and_then(|n| self.skills.envelope_of(n)).map(|e| e.measured()).unwrap_or_default();
        let intent = Intent {
            method: method.to_owned(),
            class,
            skill: skill.map(str::to_owned),
            linear_norm,
            angular_norm,
            measured,
            peer: *peer,
            now_ms: crate::agent::now_ms(),
        };
        // One decision at a time, from the token push to the handling of the verdict (see `decision`).
        let _decision = self.decide_lock();
        // The node fetches the token synchronously per command; here the poll loop's latest
        // answer is pushed right before judging so the view is at most one poll old.
        let view = self.feeds.token.borrow().clone();
        self.gate.set_token(&view);
        let enforcing = self.gate.enforces();
        // Tick before a command (ADAPTER_CONTRACT section 2). The library's command entry does not service a
        // step whose duration has elapsed: a command that reached it before the next tick of the tick loop was
        // answered — and reported to the issuer — as a step-duration refusal, although the tick then completed
        // that step in the ordinary way. What the tick says is handled exactly as the tick loop handles it.
        // Only while the last lookup was answered: the tick also runs the recheck, and a recheck on an unanswered
        // lookup counts once per call towards `permit_grace_n`, so a tick per command would end the grace after
        // that many commands instead of that many lookups. While the issuer is unanswered the tick loop alone ticks.
        if view.reachable {
            // The tick is given the time now, not the time the intent was built: the decision lock above may have
            // been waited for.
            for t in self.gate.tick(crate::agent::now_ms()) {
                tracing::info!(path = t.path, state = t.state, reason = t.reason, step_complete = t.step_complete, permit = t.permit_active, "gate tick before command");
                self.handle(0, None, &t, enforcing);
            }
        }
        let mut j = self.gate.judge(&intent);

        // Issuer-first (contract I-5): an enforcing gate may not forward while reports are
        // failing — there would be a decision the ledger never sees.
        if enforcing && j.forward && !self.feeds.report_healthy.load(Ordering::Relaxed) {
            j.forward = false;
            j.state = "BLOCK".to_owned();
            j.reason = "ERR_REPORT_UNAVAILABLE".to_owned();
        }

        let forward = self.handle(conn, Some(peer), &j, enforcing);
        if forward {
            tracing::debug!(conn, uid = peer.uid, method, ?class, skill, reason = j.reason, mode = j.effective_mode, judged_total = n, "forward");
        } else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            tracing::info!(conn, uid = peer.uid, method, ?class, skill, state = j.state, reason = j.reason, mode = j.effective_mode, "drop");
        }
        forward
    }

    /// Every gate outcome passes through here: the report (only from an enforcing gate — a
    /// non-judging gate must not write PERMITs it never judged, H-B2), the stop-once
    /// transition, and the observe-mode passthrough. Returns whether the bytes may be
    /// forwarded (meaningful for the command path only).
    fn log_line(&self, v: serde_json::Value) {
        use std::io::Write;
        if let Some(f) = self.gate_log.lock().expect("gate log lock").as_mut() {
            let _ = writeln!(f, "{}", v);
        }
    }

    pub fn record_note(&self,conn:u64,peer:&Peer,text_len:usize)->std::io::Result<()> {
        use std::io::Write;
        let value=serde_json::json!({"t_ms":crate::agent::now_ms(),"kind":"note","method":"robot.vetbookNote", "conn":conn,"uid":peer.uid,"text_len_bytes":text_len,"scope":"adapter_local_audit_not_blackbox"});
        let mut guard=self.gate_log.lock().expect("gate log lock");
        if let Some(f)=guard.as_mut(){writeln!(f,"{}",value)}else{writeln!(std::io::stderr().lock(),"{}",value)}
    }

    pub fn handle(&self, conn: u64, peer: Option<&Peer>, j: &Judgment, enforcing: bool) -> bool {
        let observe = j.effective_mode == "observe";
        self.log_line(serde_json::json!({
            "t_ms": crate::agent::now_ms(), "kind": "outcome", "path": j.path, "state": j.state,
            "reason": j.reason, "detail": j.detail, "forward": j.forward, "report": j.report,
            "permit_active": j.permit_active, "step_active": j.step_active,
            "estop_active": j.estop_active, "step_complete": j.step_complete, "fatal": j.fatal,
            "mode": j.effective_mode, "enforcing": enforcing, "conn": conn,
            "uid": peer.map(|p| p.uid),
            // M1-b (2026-09-15): the ids this outcome was reported under, so an observer can
            // tie a PERMIT to the token the issuer signed instead of pairing by clock.
            "chain_id": j.report_chain_id, "token_id": j.report_token_id,
        }));
        // observe-mode contract / contract I-7: under observe the verdict is recorded, never applied —
        // no drop, no stop. Under enforce the verdict is the whole answer.
        let verdict_forward = j.forward;
        let forward = if !enforcing { true } else if observe { true } else { verdict_forward };

        if enforcing && !observe {
            // A command refusal and a recheck/step/safety refusal both end the permit; the
            // tracker sends robot.stop exactly once per PERMIT→refusal edge (LLD D5).
            let passed = if j.path == "command" { verdict_forward } else { !j.is_stop_event() && !(j.path == "step" && j.step_complete) };
            let transition = self.tracker.lock().expect("tracker lock").observe(passed);
            if transition {
                tracing::warn!(conn, path = j.path, state = j.state, reason = j.reason, "PERMIT ended — requesting robot.stop");
                self.log_line(serde_json::json!({"t_ms": crate::agent::now_ms(), "kind": "stop", "path": j.path, "state": j.state, "reason": j.reason}));
                if self.stop_tx.try_send(()).is_err() {
                    tracing::warn!(conn, "stop request could not be queued (safety task busy or gone)");
                }
            }
        }

        if enforcing && j.report {
            if let Some(agent) = &self.agent {
                let decision = match j.state.as_str() {
                    "PERMIT" => tokenv1::Decision::Permit,
                    "ESTOP" => tokenv1::Decision::Estop,
                    _ => tokenv1::Decision::Block,
                };
                let ev = self.feeds.evidence.borrow().clone();
                agent.report(tokenv1::ReportDecisionRequest {
                    robot_id: self.robot_id.clone(),
                    chain_id: j.report_chain_id.clone(),
                    token_id: j.report_token_id.clone(),
                    decision: decision as i32,
                    reason_code: j.reason.clone(),
                    evidence: ev.map(|e| tokenv1::EvidenceSummary {
                        source: e.source,
                        object_id: e.object_id,
                        confidence: e.confidence as f32,
                        unix_ms: e.received_ms,
                    }),
                    step_complete: j.step_complete,
                    // SK-3: what consumed the step (complete:timeout on this adapter's
                    // duration rows) — the issuer's completion rule reads it.
                    detail: if !j.step_complete && (j.fatal || j.path=="safety") {
                        let safety=self.feeds.safety.borrow().clone();
                        match safety {Some(s) if !s.detail.is_empty()=>format!("{}; safety={}",j.detail,serde_json::to_string(&s.detail).unwrap_or_default()),_=>j.detail.clone()}
                    } else {j.detail.clone()},
                    fatal: j.fatal,
                    // The UDS/plaintext evidence plane carries no SROS2-style sender auth.
                    evidence_provenance: "unenforced".to_owned(),
                    effective_mode: j.effective_mode.clone(),
                    // OI-01 (2026-10-01): delivery metadata is the robot agent's to stamp
                    // (decided_unix_ms, agent_run_id, agent_seq, delivery); the adapter
                    // leaves the fields empty — "did not say", never a claim.
                    decided_unix_ms: 0,
                    agent_seq: 0,
                    agent_run_id: String::new(),
                    delivery: String::new(),
                    ..Default::default()
                });
                self.reported.fetch_add(1, Ordering::Relaxed);
                let _ = peer;
            }
        }
        forward
    }

    /// One turn of the gate's clock: push the newest token view, tick, and handle what the tick says.
    pub fn tick_once(&self) {
        let _decision = self.decide_lock();
        // The view is copied out first: the watch's read lock is not held while the gate handle is waited for.
        let view = self.feeds.token.borrow().clone();
        self.gate.set_token(&view);
        let enforcing = self.gate.enforces();
        for j in self.gate.tick(crate::agent::now_ms()) {
            tracing::info!(path = j.path, state = j.state, reason = j.reason, step_complete = j.step_complete, permit = j.permit_active, "gate tick");
            self.handle(0, None, &j, enforcing);
        }
    }

    /// The decision lock. A poisoned lock is taken all the same: the guarded value is `()`, and refusing every
    /// later decision because one thread panicked would stop the tick loop from ending permits.
    fn decide_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.decision.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The safety feed's outcome, handled under the decision lock like every other.
    pub fn observe_safety_once(&self, s: &SafetyState) {
        let _decision = self.decide_lock();
        if let Some(j) = self.gate.observe_safety(s) {
            tracing::warn!(state = j.state, reason = j.reason, "safety feed outcome");
            let enforcing = self.gate.enforces();
            self.handle(0, None, &j, enforcing);
        }
    }

    pub fn judged_total(&self) -> u64 {
        self.judged.load(Ordering::Relaxed)
    }
    pub fn dropped_total(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
    pub fn reported_total(&self) -> u64 {
        self.reported.load(Ordering::Relaxed)
    }
    pub fn stops_sent(&self) -> u64 {
        self.tracker.lock().expect("tracker lock").stops_sent()
    }
}

/// The gate's clock: every `every`, push the newest token view and run the recheck + step
/// timer paths (the node's `on_permit_recheck` / `on_step_timer`). Outcomes that publish or
/// report go through `handle()`.
pub async fn tick_loop(shared: Arc<Shared>, every: std::time::Duration) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        shared.tick_once();
    }
}

/// Feeds → gate: the safety feed on every change (an UNSAFE reading may latch E-STOP, whose
/// outcome is handled like any other), the evidence feed on every change.
pub async fn feed_loop(shared: Arc<Shared>) {
    let mut safety = shared.feeds.safety.clone();
    let mut evidence = shared.feeds.evidence.clone();
    loop {
        tokio::select! {
            r = safety.changed() => {
                if r.is_err() { return; }
                let cur = safety.borrow_and_update().clone();
                if let Some(s) = cur {
                    shared.observe_safety_once(&s);
                }
            }
            r = evidence.changed() => {
                if r.is_err() { return; }
                let cur = evidence.borrow_and_update().clone();
                if let Some(e) = cur {
                    shared.gate.observe_evidence(&e);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records the calls the adapter makes on the gate, in order. `tick` answers with the ordinary completion of a
    /// step whose duration has elapsed; `judge` answers the command that follows it.
    struct OrderGate {
        calls: Mutex<Vec<&'static str>>,
    }

    impl Gate for OrderGate {
        fn name(&self) -> String {
            "order".to_owned()
        }
        fn enforces(&self) -> bool {
            true
        }
        fn effective_mode(&self) -> String {
            "enforce".to_owned()
        }
        fn set_token(&self, _view: &TokenView) {
            self.calls.lock().expect("calls").push("set_token");
        }
        fn observe_safety(&self, _s: &SafetyState) -> Option<Judgment> {
            None
        }
        fn observe_evidence(&self, _e: &EvidenceSnapshot) {}
        fn judge(&self, _intent: &Intent) -> Judgment {
            self.calls.lock().expect("calls").push("judge");
            Judgment { path: "command", state: "BLOCK".to_owned(), reason: "ERR_TOKEN_CONSUMED".to_owned(), effective_mode: "enforce".to_owned(), ..Default::default() }
        }
        fn tick(&self, _now_ms: i64) -> Vec<Judgment> {
            self.calls.lock().expect("calls").push("tick");
            vec![Judgment {
                path: "step",
                state: "PERMIT".to_owned(),
                reason: "OK".to_owned(),
                detail: "complete:timeout".to_owned(),
                report: true,
                step_complete: true,
                effective_mode: "enforce".to_owned(),
                ..Default::default()
            }]
        }
    }

    /// Stands in for the library in one interleaving: the tick loop's tick fires a step completion, and while that
    /// tick is still on its way back to the tick loop, a command arrives on another thread. Every later tick has
    /// nothing to say, and the command is answered as a real gate answers it after the step ended.
    struct RaceGate {
        ticks: std::sync::atomic::AtomicUsize,
        first_tick_entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    }

    impl Gate for RaceGate {
        fn name(&self) -> String {
            "race".to_owned()
        }
        fn enforces(&self) -> bool {
            true
        }
        fn effective_mode(&self) -> String {
            "enforce".to_owned()
        }
        fn set_token(&self, _view: &TokenView) {}
        fn observe_safety(&self, _s: &SafetyState) -> Option<Judgment> {
            None
        }
        fn observe_evidence(&self, _e: &EvidenceSnapshot) {}
        fn judge(&self, _intent: &Intent) -> Judgment {
            Judgment { path: "command", state: "BLOCK".to_owned(), reason: "ERR_TOKEN_CONSUMED".to_owned(), report: true, effective_mode: "enforce".to_owned(), ..Default::default() }
        }
        fn tick(&self, _now_ms: i64) -> Vec<Judgment> {
            if self.ticks.fetch_add(1, Ordering::SeqCst) > 0 {
                return Vec::new();
            }
            if let Some(tx) = self.first_tick_entered.lock().expect("signal").take() {
                let _ = tx.send(());
            }
            // The completion is decided; the tick loop has not handled it yet.
            std::thread::sleep(std::time::Duration::from_millis(200));
            vec![Judgment {
                path: "step",
                state: "PERMIT".to_owned(),
                reason: "OK".to_owned(),
                detail: "complete:timeout".to_owned(),
                report: true,
                step_complete: true,
                effective_mode: "enforce".to_owned(),
                ..Default::default()
            }]
        }
    }

    /// A gate decision and the handling of what it returned are one step. The tick loop and the command tasks run
    /// on different threads: when the tick loop's tick fired a step completion and a command was handled before the
    /// tick loop had handled that completion, the command's refusal was logged, and reported to the issuer, ahead of
    /// the completion of the step it follows — the order ADAPTER_CONTRACT section 2 asks an adapter to keep ("handles
    /// what the tick says first").
    #[test]
    fn a_command_is_not_handled_between_a_tick_and_the_handling_of_what_the_tick_said() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let gate = Arc::new(RaceGate { ticks: std::sync::atomic::AtomicUsize::new(0), first_tick_entered: Mutex::new(Some(entered_tx)) });
        let (_token_tx, token) = watch::channel(TokenView { reachable: true, ..TokenView::default() });
        let (_safety_tx, safety) = watch::channel(None);
        let (_evidence_tx, evidence) = watch::channel(None);
        let (stop_tx, _stop_rx) = mpsc::channel(4);
        let path = std::env::temp_dir().join(format!("pail-duckd-race-{}-{}.ndjson", std::process::id(), crate::agent::now_ms()));
        let log = std::fs::OpenOptions::new().create(true).append(true).open(&path).expect("gate log");
        let shared = Arc::new(Shared::new(
            gate,
            None,
            Feeds { token, safety, evidence, report_healthy: Arc::new(AtomicBool::new(true)) },
            stop_tx,
            "robot-1".to_owned(),
            Some(log),
            SkillTable::default(),
        ));
        let ticker = {
            let shared = shared.clone();
            std::thread::spawn(move || shared.tick_once())
        };
        entered_rx.recv_timeout(std::time::Duration::from_secs(5)).expect("the tick loop's tick started");
        // the command arrives while the completion is on its way back to the tick loop
        let forwarded = shared.judge(1, &Peer { uid: 0, gid: 0, pid: None }, "robot.setTwist", Some(ActionClass::Move), None, 0.1, 0.0);
        ticker.join().expect("tick thread");
        assert!(!forwarded);
        let text = std::fs::read_to_string(&path).expect("gate log readable");
        let _ = std::fs::remove_file(&path);
        let paths: Vec<String> = text
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).expect("ndjson"))
            .filter(|v| v["kind"] == "outcome")
            .map(|v| v["path"].as_str().unwrap_or("").to_owned())
            .collect();
        assert_eq!(paths, vec!["step", "command"], "the command's refusal was handled before the completion it follows: {text}");
    }

    fn shared_around(gate: Arc<OrderGate>, view: TokenView, tag: &str) -> (Shared, std::path::PathBuf) {
        let (_token_tx, token) = watch::channel(view);
        let (_safety_tx, safety) = watch::channel(None);
        let (_evidence_tx, evidence) = watch::channel(None);
        let (stop_tx, _stop_rx) = mpsc::channel(4);
        let path = std::env::temp_dir().join(format!("pail-duckd-{tag}-{}-{}.ndjson", std::process::id(), crate::agent::now_ms()));
        let log = std::fs::OpenOptions::new().create(true).append(true).open(&path).expect("gate log");
        let shared = Shared::new(
            gate,
            None,
            Feeds { token, safety, evidence, report_healthy: Arc::new(AtomicBool::new(true)) },
            stop_tx,
            "robot-1".to_owned(),
            Some(log),
            SkillTable::default(),
        );
        (shared, path)
    }

    /// `pail_gate_tick` also runs the recheck, and a recheck that finds the issuer unanswered counts once per call
    /// towards `permit_grace_n` (measured through the C ABI: libpail_gate/test/test_step_clock_injection.cpp, row
    /// `abi_ticks_on_an_unanswered_lookup_use_the_grace_up_per_call`). A tick on every command would end the grace
    /// after `permit_grace_n` commands instead of `permit_grace_n` lookups. While the last lookup is unanswered the
    /// command path leaves the tick to the tick loop.
    #[test]
    fn a_command_does_not_tick_the_gate_while_the_lookup_is_unanswered() {
        let gate = Arc::new(OrderGate { calls: Mutex::new(Vec::new()) });
        let unanswered = TokenView { reachable: false, unreachable_streak: 1, ..TokenView::default() };
        let (shared, path) = shared_around(gate.clone(), unanswered, "grace");
        for _ in 0..5 {
            shared.judge(1, &Peer { uid: 0, gid: 0, pid: None }, "robot.setTwist", Some(ActionClass::Move), None, 0.1, 0.0);
        }
        let _ = std::fs::remove_file(&path);
        let calls = gate.calls.lock().expect("calls").clone();
        assert_eq!(calls.iter().filter(|c| **c == "tick").count(), 0, "five commands on an unanswered lookup ticked the gate: {calls:?}");
        assert_eq!(calls.iter().filter(|c| **c == "judge").count(), 5);
        assert_eq!(calls.iter().filter(|c| **c == "set_token").count(), 5);
    }

    /// ADAPTER_CONTRACT section 2: an adapter ticks the gate before it hands it a command. `pail_gate_command`
    /// does not service a step whose duration has elapsed; a command that reaches the gate before the next tick is
    /// answered, and reported, as a step-duration refusal although the tick completes that step in the ordinary way
    /// (measured through the C ABI: libpail_gate/test/test_step_clock_injection.cpp, rows `abi_command_before_tick_…`
    /// and `abi_tick_before_command_completes_first`). So the command path ticks first and handles what the tick
    /// says before the command is judged.
    #[test]
    fn a_command_is_judged_after_the_gate_was_ticked_and_the_ticks_outcome_was_handled() {
        let gate = Arc::new(OrderGate { calls: Mutex::new(Vec::new()) });
        let answered = TokenView { reachable: true, ..TokenView::default() };
        let (shared, path) = shared_around(gate.clone(), answered, "order");
        let forwarded = shared.judge(1, &Peer { uid: 0, gid: 0, pid: None }, "robot.setTwist", Some(ActionClass::Move), None, 0.1, 0.0);
        assert!(!forwarded, "the command after the step's end is not forwarded");
        assert_eq!(*gate.calls.lock().expect("calls"), vec!["set_token", "tick", "judge"]);
        let text = std::fs::read_to_string(&path).expect("gate log readable");
        let _ = std::fs::remove_file(&path);
        let outcomes: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).expect("ndjson"))
            .filter(|v| v["kind"] == "outcome")
            .collect();
        let paths: Vec<&str> = outcomes.iter().map(|v| v["path"].as_str().unwrap_or("")).collect();
        assert_eq!(paths, vec!["step", "command"], "the tick's outcome is handled before the command's: {text}");
        assert_eq!(outcomes[0]["step_complete"], true);
        assert_eq!(outcomes[0]["detail"], "complete:timeout");
        assert_eq!(outcomes[1]["reason"], "ERR_TOKEN_CONSUMED");
    }

    /// Records the time each tick was given.
    struct ClockGate {
        ticks: Mutex<Vec<i64>>,
    }

    impl Gate for ClockGate {
        fn name(&self) -> String {
            "clock".to_owned()
        }
        fn enforces(&self) -> bool {
            true
        }
        fn effective_mode(&self) -> String {
            "enforce".to_owned()
        }
        fn set_token(&self, _view: &TokenView) {}
        fn observe_safety(&self, _s: &SafetyState) -> Option<Judgment> {
            None
        }
        fn observe_evidence(&self, _e: &EvidenceSnapshot) {}
        fn judge(&self, _intent: &Intent) -> Judgment {
            Judgment { path: "command", state: "BLOCK".to_owned(), reason: "ERR_NO_TOKEN".to_owned(), effective_mode: "enforce".to_owned(), ..Default::default() }
        }
        fn tick(&self, now_ms: i64) -> Vec<Judgment> {
            self.ticks.lock().expect("ticks").push(now_ms);
            Vec::new()
        }
    }

    /// A command can wait for the decision lock while another decision is handled. The tick it makes before it is
    /// judged is given the time after that wait: the time at which the command arrived would tick the gate in the
    /// past, behind the tick the lock was held for.
    #[test]
    fn a_command_that_waited_for_the_decision_lock_ticks_with_the_time_after_the_wait() {
        let gate = Arc::new(ClockGate { ticks: Mutex::new(Vec::new()) });
        let (_token_tx, token) = watch::channel(TokenView { reachable: true, ..TokenView::default() });
        let (_safety_tx, safety) = watch::channel(None);
        let (_evidence_tx, evidence) = watch::channel(None);
        let (stop_tx, _stop_rx) = mpsc::channel(4);
        let path = std::env::temp_dir().join(format!("pail-duckd-clock-{}-{}.ndjson", std::process::id(), crate::agent::now_ms()));
        let log = std::fs::OpenOptions::new().create(true).append(true).open(&path).expect("gate log");
        let shared = Arc::new(Shared::new(
            gate.clone(),
            None,
            Feeds { token, safety, evidence, report_healthy: Arc::new(AtomicBool::new(true)) },
            stop_tx,
            "robot-1".to_owned(),
            Some(log),
            SkillTable::default(),
        ));
        let held = shared.decide_lock();
        let caller = {
            let shared = shared.clone();
            std::thread::spawn(move || {
                shared.judge(1, &Peer { uid: 0, gid: 0, pid: None }, "robot.setTwist", Some(ActionClass::Move), None, 0.1, 0.0);
            })
        };
        // the command has arrived and is waiting for the lock
        std::thread::sleep(std::time::Duration::from_millis(200));
        let released = crate::agent::now_ms();
        drop(held);
        caller.join().expect("the command's thread");
        let _ = std::fs::remove_file(&path);
        let ticks = gate.ticks.lock().expect("ticks").clone();
        assert_eq!(ticks.len(), 1, "one tick before the command: {ticks:?}");
        assert!(ticks[0] >= released, "the tick was given a time {} ms before the lock was released", released - ticks[0]);
    }
}
