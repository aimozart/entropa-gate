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
        for bad in ["crash", "exit7"] {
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
}

/// Other platforms: no memory cap can be enforced here yet, so the supervisor refuses to start (fail closed).
#[cfg(not(target_os = "linux"))]
#[test]
fn r0_off_linux_the_supervisor_refuses_to_start() {
    assert_eq!(Supervisor::new(cfg()).err(), Some("unsupported"));
}
