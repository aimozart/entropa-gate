//! The supervised detector child: a fake child (no model) answers, hangs, crashes, floods, exits, eats memory. Every limit is the
//! supervisor's: the deadline (the child is killed and reaped), the reply size, the memory cap, one worker that never queues.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use entropa_detector_runtime::{Config, Limits, Supervisor};
use entropa_tiers::detector::{Detector, DetectorOutcome};
use entropa_tokens::Tier;
use std::time::{Duration, Instant};

fn cfg() -> Config {
    Config {
        program: env!("CARGO_BIN_EXE_entropa-fake-detector").into(),
        args: vec![],
        work_dir: std::env::temp_dir(),
        limits: Limits::default(),
    }
}

/// Linux: the supervisor starts; the slack is what a busy CI runner may add on top of the budget.
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    const SLACK: Duration = Duration::from_millis(100);

    fn sup() -> Supervisor {
        Supervisor::new(cfg()).expect("starts on Linux")
    }
    fn timed(s: &Supervisor, payload: &str, budget_ms: u32) -> (DetectorOutcome, Duration) {
        let t = Instant::now();
        let o = s.score(Tier::T2, payload.as_bytes(), budget_ms);
        (o, t.elapsed())
    }
    fn scored(o: &DetectorOutcome) -> Option<u16> {
        match o {
            DetectorOutcome::Scored { score_milli, .. } => Some(*score_milli),
            _ => None,
        }
    }
    fn alive(pid: u32) -> bool {
        // a reaped child leaves no /proc entry (a zombie would still have one)
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    }

    #[test]
    fn r1_an_answer_round_trips_and_the_latency_is_within_the_budget() {
        let s = sup();
        let (o, _) = timed(&s, "answer:420", 2000);
        assert_eq!(scored(&o), Some(420), "{o:?}");
        let DetectorOutcome::Scored { latency_ms, .. } = o else {
            unreachable!()
        };
        assert!(latency_ms <= 2000);
        assert_eq!(scored(&timed(&s, "answer:0", 2000).0), Some(0));
        assert_eq!(scored(&timed(&s, "answer:1000", 2000).0), Some(1000));
    }

    #[test]
    fn r1c_unasked_replies_are_not_stored_up_between_calls() {
        let s = sup();
        let count =
            std::env::temp_dir().join(format!("detector-stream-{}.count", std::process::id()));
        let _ = std::fs::remove_file(&count);
        let (o, _) = timed(&s, &format!("stream:{}", count.display()), 2000);
        assert_eq!(scored(&o), Some(1), "{o:?}");
        std::thread::sleep(Duration::from_secs(1));
        // the child can only have written what the pipe and a bounded queue hold; more means the parent kept it all
        let written = 1000 * std::fs::metadata(&count).map_or(0, |m| m.len());
        assert!(
            written < 100_000,
            "the parent took {written} unasked replies"
        );
        // and the next call still sees that the child does not follow the wire
        assert_eq!(
            timed(&s, "answer:7", 2000).0,
            DetectorOutcome::Error("bad_frame")
        );
    }

    #[test]
    fn r1b_a_reply_that_is_not_a_score_from_0_to_1000_is_bad_frame_and_the_worker_is_replaced() {
        let s = sup();
        for bad in ["junk", "answer:1001", "answer:-1", "answer:", "short"] {
            let (o, _) = timed(&s, bad, 2000);
            assert_eq!(o, DetectorOutcome::Error("bad_frame"), "{bad}");
            assert_eq!(
                scored(&timed(&s, "answer:7", 2000).0),
                Some(7),
                "after {bad}"
            );
        }
    }

    #[test]
    fn r2_a_hung_child_is_a_timeout_within_the_budget_is_killed_and_reaped_and_a_fresh_worker_serves_the_next_call(
    ) {
        let s = sup();
        assert_eq!(scored(&timed(&s, "answer:1", 2000).0), Some(1));
        let pid = s.worker_pid().expect("a worker");
        let (o, took) = timed(&s, "hang", 200);
        assert!(
            matches!(o, DetectorOutcome::Timeout { latency_ms } if latency_ms >= 200),
            "{o:?}"
        );
        assert!(took <= Duration::from_millis(200) + SLACK, "{took:?}");
        assert!(!alive(pid), "the hung child is gone");
        assert_eq!(s.worker_pid(), None);
        assert_eq!(scored(&timed(&s, "answer:5", 2000).0), Some(5));
        assert_ne!(s.worker_pid(), Some(pid));
    }

    #[test]
    fn r3_a_child_that_hangs_every_third_call_never_stalls_a_caller() {
        let s = sup();
        for i in 0..60 {
            let (o, took) = timed(&s, if i % 3 == 2 { "hang" } else { "answer:3" }, 100);
            assert!(
                took <= Duration::from_millis(100) + SLACK,
                "call {i}: {took:?}"
            );
            if i % 3 == 2 {
                assert!(
                    matches!(o, DetectorOutcome::Timeout { .. }),
                    "call {i}: {o:?}"
                );
            } else {
                assert_eq!(scored(&o), Some(3), "call {i}");
            }
        }
    }

    #[test]
    fn r4_a_crash_or_a_nonzero_exit_is_error_crash_and_the_next_call_is_served() {
        let s = sup();
        for bad in ["boom", "exit7"] {
            let (o, took) = timed(&s, bad, 2000);
            assert_eq!(o, DetectorOutcome::Error("crash"), "{bad}");
            assert!(took < Duration::from_millis(1000), "{bad}: {took:?}");
            assert_eq!(
                scored(&timed(&s, "answer:9", 2000).0),
                Some(9),
                "after {bad}"
            );
        }
    }

    #[test]
    fn r5_busy_never_queues_a_second_call_while_one_is_in_flight_returns_busy_at_once() {
        let s = std::sync::Arc::new(sup());
        let s2 = s.clone();
        let first = std::thread::spawn(move || s2.score(Tier::T2, b"slow:800", 2000));
        std::thread::sleep(Duration::from_millis(150));
        let (o, took) = timed(&s, "answer:1", 2000);
        assert_eq!(o, DetectorOutcome::Error("busy"));
        assert!(took < Duration::from_millis(50), "{took:?}");
        assert_eq!(scored(&first.join().unwrap()), Some(1));
    }

    #[test]
    fn r6_a_child_over_the_memory_cap_is_killed_and_the_outcome_is_error_memory() {
        let mut c = cfg();
        c.limits.max_rss_bytes = 64 << 20;
        let s = Supervisor::new(c).unwrap();
        let (o, took) = timed(&s, "mem:256", 5000);
        assert_eq!(o, DetectorOutcome::Error("memory"));
        assert!(took < Duration::from_millis(5000), "{took:?}");
        assert_eq!(s.worker_pid(), None);
    }

    #[test]
    fn r7_the_child_gets_an_empty_environment() {
        let s = sup();
        assert_eq!(scored(&timed(&s, "env", 2000).0), Some(0));
    }

    /// The fake child's `env` count leaves out only the coverage runtime's own name: a variable that is passed is still counted,
    /// so r7 cannot pass because of that exclusion.
    #[test]
    fn r7b_the_fake_child_still_counts_a_variable_it_is_given() {
        use std::io::{Read, Write};
        let count = |vars: &[(&str, &str)]| {
            let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_entropa-fake-detector"));
            c.env_clear()
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped());
            for (k, v) in vars {
                c.env(k, v);
            }
            let mut child = c.spawn().unwrap();
            let mut i = child.stdin.take().unwrap();
            i.write_all(&3u32.to_be_bytes()).unwrap();
            i.write_all(b"env").unwrap();
            drop(i);
            let mut o = Vec::new();
            child.stdout.take().unwrap().read_to_end(&mut o).unwrap();
            child.wait().unwrap();
            String::from_utf8(o[4..].to_vec()).unwrap()
        };
        assert_eq!(count(&[("PATH", "/nowhere")]), "1");
        assert_eq!(
            count(&[("PATH", "/nowhere"), ("__LLVM_PROFILE_RT_INIT_ONCE", "x")]),
            "1"
        );
        assert_eq!(
            count(&[("__LLVM_PROFILE_RT_INIT_ONCE_X", "x")]),
            "1",
            "only the exact name is left out"
        );
    }

    #[test]
    fn r8_a_request_over_the_size_cap_is_refused_before_any_child_sees_it() {
        let mut c = cfg();
        c.limits.max_request_bytes = 1024;
        let s = Supervisor::new(c).unwrap();
        let big = format!("answer:{}", "1".repeat(1100));
        assert_eq!(timed(&s, &big, 2000).0, DetectorOutcome::Error("too_large"));
        assert_eq!(s.worker_pid(), None, "no child was started for it");
    }

    #[test]
    fn r9_a_flood_of_output_is_bad_frame_at_once_and_the_child_is_killed() {
        let s = sup();
        let (o, took) = timed(&s, "flood", 2000);
        assert_eq!(o, DetectorOutcome::Error("bad_frame"));
        assert!(took < Duration::from_millis(1000), "{took:?}");
        assert_eq!(s.worker_pid(), None);
    }

    #[test]
    fn r10_a_reply_nobody_asked_for_is_bad_frame_on_the_next_call() {
        let s = sup();
        assert_eq!(scored(&timed(&s, "double", 2000).0), Some(1));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            timed(&s, "answer:4", 2000).0,
            DetectorOutcome::Error("bad_frame")
        );
        assert_eq!(scored(&timed(&s, "answer:4", 2000).0), Some(4));
    }

    #[test]
    fn r11_a_program_that_cannot_start_is_error_spawn() {
        let mut c = cfg();
        c.program = "/nonexistent/entropa-no-such-detector".into();
        let s = Supervisor::new(c).unwrap();
        assert_eq!(
            timed(&s, "answer:1", 2000).0,
            DetectorOutcome::Error("spawn")
        );
    }

    #[test]
    fn r12_dropping_the_supervisor_kills_and_reaps_its_child() {
        let s = sup();
        assert_eq!(scored(&timed(&s, "answer:1", 2000).0), Some(1));
        let pid = s.worker_pid().unwrap();
        drop(s);
        assert!(!alive(pid));
    }

    /// Whether a process still runs (a stopped helper may stay a zombie until init collects it: that is not running).
    fn running(pid: u32) -> bool {
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
            s.rsplit(')')
                .next()
                .is_some_and(|r| !r.trim_start().starts_with(['Z', 'X']))
        })
    }
    /// Ask for a helper with `cmd`; the outcome and the helper's process id.
    fn with_helper(s: &Supervisor, cmd: &str, budget_ms: u32) -> (DetectorOutcome, Duration, u32) {
        let f = std::env::temp_dir().join(format!("detector-{cmd}-{}.pid", std::process::id()));
        let _ = std::fs::remove_file(&f);
        let (o, took) = timed(s, &format!("{cmd}:{}", f.display()), budget_ms);
        let pid = std::fs::read_to_string(&f).unwrap().parse().unwrap();
        (o, took, pid)
    }
    /// True once the process has stopped; gives up after a second.
    fn stops(pid: u32) -> bool {
        (0..100).any(|_| {
            let gone = !running(pid);
            if !gone {
                std::thread::sleep(Duration::from_millis(10));
            }
            gone
        })
    }
    /// The helper that a failed check would leave behind is stopped before the test ends.
    fn assert_stopped(pid: u32, when: &str) {
        let ok = stops(pid);
        if !ok {
            let _ = std::process::Command::new("kill")
                .arg(pid.to_string())
                .status();
        }
        assert!(ok, "the child's helper process still runs {when}");
    }

    #[test]
    fn r13_a_helper_the_child_started_is_stopped_with_it_on_a_timeout() {
        let s = sup();
        let (o, _, helper) = with_helper(&s, "helper", 500);
        assert!(matches!(o, DetectorOutcome::Timeout { .. }), "{o:?}");
        assert_stopped(helper, "after a timeout");
        assert_eq!(scored(&timed(&s, "answer:5", 2000).0), Some(5));
    }

    #[test]
    fn r14_a_helper_the_child_started_is_stopped_when_the_supervisor_is_dropped() {
        let s = sup();
        let (o, _, helper) = with_helper(&s, "helper-answer", 2000);
        assert_eq!(scored(&o), Some(5), "{o:?}");
        assert!(running(helper), "the helper lives as long as its worker");
        drop(s);
        assert_stopped(helper, "after the drop");
    }

    #[test]
    fn r15_a_child_that_exits_while_a_helper_holds_its_pipes_is_a_crash_at_once() {
        let s = sup();
        let (o, took, helper) = with_helper(&s, "helper-exit", 3000);
        assert_stopped(helper, "after its parent exited");
        assert_eq!(o, DetectorOutcome::Error("crash"));
        assert!(took < Duration::from_millis(1500), "{took:?}");
    }

    #[test]
    fn r16_a_second_reply_sent_with_the_first_is_never_taken_for_the_next_answer() {
        let s = sup();
        for i in 0..50 {
            assert_eq!(scored(&timed(&s, "twice", 2000).0), Some(5), "call {i}");
            assert_eq!(
                timed(&s, "answer:7", 2000).0,
                DetectorOutcome::Error("bad_frame"),
                "call {i}"
            );
        }
        assert_eq!(scored(&timed(&s, "answer:7", 2000).0), Some(7));
    }

    #[test]
    fn r17_a_single_byte_that_waits_before_a_request_is_bad_frame_and_replaces_the_worker() {
        let s = sup();
        assert_eq!(scored(&timed(&s, "stray", 2000).0), Some(5));
        let pid = s.worker_pid().unwrap();
        // the child would never answer this one: only the waiting byte can give the reason, before the request is sent
        assert_eq!(
            timed(&s, "hang", 500).0,
            DetectorOutcome::Error("bad_frame")
        );
        assert!(!alive(pid));
        assert_eq!(scored(&timed(&s, "answer:7", 2000).0), Some(7));
    }
}

/// Other platforms: no memory cap can be enforced here yet, so the supervisor refuses to start (fail closed).
#[cfg(not(target_os = "linux"))]
#[test]
fn r0_off_linux_the_supervisor_refuses_to_start() {
    assert_eq!(Supervisor::new(cfg()).err(), Some("unsupported"));
}
