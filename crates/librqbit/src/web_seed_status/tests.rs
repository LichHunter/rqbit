#![allow(clippy::needless_return)]

//! The status of a web seed as a value: what each update does to the snapshot, and how the
//! snapshot is serialized. What the task of a web seed makes of its requests is tested in
//! `tests/protocol_web_seeds_stats.rs` and `torrent_state/live/web_seed/exit_tests.rs`.

use std::time::Duration;

use super::*;

fn status() -> Arc<WebSeedStatus> {
    return WebSeedStatus::new(0, &"http://mirror.test/pub/".parse().unwrap());
}

#[test]
fn a_new_status_has_done_nothing() {
    let stats = status().snapshot();
    assert_eq!(
        stats,
        WebSeedStats {
            id: 0,
            url: "http://mirror.test/pub/".to_owned(),
            state: WebSeedState::Idle,
            requests: 0,
            fetched_bytes: 0,
            pieces_ok: 0,
            failures: WebSeedFailures::default(),
            strikes: 0,
            last_error: None,
        }
    );
}

/// What the HTTP client tells a status: a request that was refused before it was sent takes the
/// count that it was told about back.
#[test]
fn the_status_counts_the_requests_that_the_client_tells_it_of() {
    let status = status();
    let log: &dyn RequestLog = status.as_ref();
    log.started();
    log.started();
    log.started();
    log.refused();
    assert_eq!(status.snapshot().requests, 2);
}

/// The URL in the stats has no query string and no fragment, and the entries of web seeds that
/// differ only there are told apart by their id.
#[test]
fn the_url_is_redacted_and_the_id_tells_seeds_with_the_same_redacted_url_apart() {
    let urls: Vec<Url> = [
        "https://mirror.test/pub/f.bin?token=SECRET-ONE#frag",
        "https://mirror.test/pub/f.bin?token=SECRET-TWO",
    ]
    .iter()
    .map(|url| url.parse().unwrap())
    .collect();
    // The ids are not the positions: the first of three was removed, say.
    let stats: Vec<WebSeedStats> = urls
        .iter()
        .zip([4, 7])
        .map(|(url, id)| WebSeedStatus::new(id, url).snapshot())
        .collect();
    assert_eq!(stats.iter().map(|s| s.id).collect::<Vec<_>>(), [4, 7]);
    for stats in &stats {
        assert_eq!(stats.url, "https://mirror.test/pub/f.bin?[redacted]");
        let json = serde_json::to_string(stats).unwrap();
        assert!(!json.contains("SECRET") && !json.contains("frag"), "{json}");
    }
}

#[test]
fn each_update_changes_what_it_is_for() {
    let status = status();
    let _run = status.start();
    status.request_started();
    status.request_started();
    status.request_refused();
    status.bytes_fetched(100);
    status.bytes_fetched(23);
    status.piece_ok();
    status.fetching(7);
    let stats = status.snapshot();
    assert_eq!(stats.requests, 1);
    assert_eq!(stats.fetched_bytes, 123);
    assert_eq!(stats.pieces_ok, 1);
    assert_eq!(stats.state, WebSeedState::Fetching { piece: 7 });
    status.idle();
    assert_eq!(status.snapshot().state, WebSeedState::Idle);
}

#[test]
fn failures_are_counted_by_kind_and_the_last_message_is_kept() {
    let status = status();
    status.failed(WebSeedFailureKind::Timeout, &"first");
    status.failed(WebSeedFailureKind::Timeout, &"second");
    status.failed(WebSeedFailureKind::NotFound, &"third");
    let stats = status.snapshot();
    assert_eq!(stats.failures.total, 3);
    assert_eq!(
        stats.failures.by_kind,
        BTreeMap::from([
            (WebSeedFailureKind::NotFound, 1),
            (WebSeedFailureKind::Timeout, 2)
        ])
    );
    assert_eq!(stats.last_error.as_deref(), Some("third"));
    // Every kind has a counter of its own.
    for kind in FAILURE_KINDS {
        let status = self::status();
        status.failed(kind, &"x");
        assert_eq!(
            status.snapshot().failures.by_kind,
            BTreeMap::from([(kind, 1)])
        );
    }
}

#[test]
fn a_long_message_is_cut_at_a_character() {
    let status = status();
    status.error(&"é".repeat(MAX_ERROR_CHARS * 2));
    let message = status.snapshot().last_error.unwrap();
    assert_eq!(message.chars().count(), MAX_ERROR_CHARS + 3);
    assert!(message.ends_with("..."));
    status.error(&"é".repeat(MAX_ERROR_CHARS));
    assert_eq!(
        status.snapshot().last_error.unwrap().chars().count(),
        MAX_ERROR_CHARS
    );
}

#[test]
fn a_wait_says_how_long_is_left_and_why() {
    let status = status();
    let _run = status.start();
    status.backing_off(Duration::from_secs(60), WebSeedFailureKind::BadStatus);
    let WebSeedState::BackingOff {
        retry_in_ms,
        reason,
    } = status.snapshot().state
    else {
        panic!("not backing off");
    };
    assert_eq!(reason, WebSeedFailureKind::BadStatus);
    assert!(
        (50_000..=60_000).contains(&retry_in_ms),
        "{retry_in_ms} ms left of 60 s"
    );
    // A wait that is over has nothing left.
    status.backing_off(Duration::ZERO, WebSeedFailureKind::Timeout);
    assert!(matches!(
        status.snapshot().state,
        WebSeedState::BackingOff { retry_in_ms: 0, .. }
    ));
    // An absurd wait does not overflow.
    status.backing_off(Duration::MAX, WebSeedFailureKind::Timeout);
    assert!(matches!(
        status.snapshot().state,
        WebSeedState::BackingOff { .. }
    ));
}

#[test]
fn disabled_and_banned_stay_until_the_next_run() {
    let status = status();
    let _run = status.start();
    status.disabled(WebSeedDisabledReason::Denied);
    status.fetching(1);
    status.backing_off(Duration::from_secs(1), WebSeedFailureKind::Timeout);
    status.idle();
    assert_eq!(
        status.snapshot().state,
        WebSeedState::Disabled {
            reason: WebSeedDisabledReason::Denied
        }
    );

    status.struck(2, false);
    assert_eq!(status.snapshot().strikes, 2);
    status.struck(3, true);
    let stats = status.snapshot();
    assert_eq!(
        (stats.strikes, stats.state),
        (3, WebSeedState::Banned { strikes: 3 })
    );
    status.fetching(1);
    status.idle();
    assert_eq!(status.snapshot().state, WebSeedState::Banned { strikes: 3 });

    // A new run starts over: idle, no strikes; the counts and the last error go on.
    status.failed(WebSeedFailureKind::Denied, &"no");
    status.request_started();
    drop(_run);
    let _again = status.start();
    let stats = status.snapshot();
    assert_eq!(stats.state, WebSeedState::Idle);
    assert_eq!(stats.strikes, 0);
    assert_eq!(stats.requests, 1);
    assert_eq!(stats.failures.total, 1);
    assert_eq!(stats.last_error.as_deref(), Some("no"));
}

#[test]
fn the_end_of_a_run_puts_what_it_left_half_done_back_to_idle() {
    let status = status();
    let run = status.start();
    status.fetching(3);
    drop(run);
    assert_eq!(status.snapshot().state, WebSeedState::Idle);

    let run = status.start();
    status.backing_off(Duration::from_secs(60), WebSeedFailureKind::Timeout);
    drop(run);
    assert_eq!(status.snapshot().state, WebSeedState::Idle);

    // A run that ends after a newer one began does not touch what the newer one is doing.
    let old = status.start();
    let _new = status.start();
    status.fetching(5);
    drop(old);
    assert_eq!(status.snapshot().state, WebSeedState::Fetching { piece: 5 });
}

#[tokio::test]
async fn a_reader_is_woken_by_a_change_made_after_it_subscribed() {
    let status = status();
    let mut changes = status.subscribe();
    assert!(!changes.has_changed().unwrap());
    status.piece_ok();
    // No wait: the change was made before `changed` was called, and is not lost.
    changes.changed().await.unwrap();
    status.request_started();
    changes.changed().await.unwrap();
}

/// The JSON that the API gives, written out: every state, with its fields.
#[test]
fn the_json_has_a_stable_shape() {
    let stats = WebSeedStats {
        id: 2,
        url: "https://mirror.test/pub/".to_owned(),
        state: WebSeedState::Idle,
        requests: 5,
        fetched_bytes: 81920,
        pieces_ok: 5,
        failures: WebSeedFailures {
            total: 3,
            by_kind: BTreeMap::from([
                (WebSeedFailureKind::BadStatus, 2),
                (WebSeedFailureKind::CorruptPiece, 1),
            ]),
        },
        strikes: 1,
        last_error: Some("unexpected HTTP status 503 Service Unavailable".to_owned()),
    };
    assert_eq!(
        serde_json::to_value(&stats).unwrap(),
        serde_json::json!({
            "id": 2,
            "url": "https://mirror.test/pub/",
            "state": {"type": "idle"},
            "requests": 5,
            "fetched_bytes": 81920,
            "pieces_ok": 5,
            "failures": {"total": 3, "by_kind": {"bad_status": 2, "corrupt_piece": 1}},
            "strikes": 1,
            "last_error": "unexpected HTTP status 503 Service Unavailable",
        })
    );
    let state = |state: WebSeedState| serde_json::to_value(state).unwrap();
    assert_eq!(
        state(WebSeedState::Fetching { piece: 12 }),
        serde_json::json!({"type": "fetching", "piece": 12})
    );
    assert_eq!(
        state(WebSeedState::BackingOff {
            retry_in_ms: 1500,
            reason: WebSeedFailureKind::TooSlow
        }),
        serde_json::json!({"type": "backing_off", "retry_in_ms": 1500, "reason": "too_slow"})
    );
    assert_eq!(
        state(WebSeedState::Disabled {
            reason: WebSeedDisabledReason::RangeIgnored
        }),
        serde_json::json!({"type": "disabled", "reason": "range_ignored"})
    );
    assert_eq!(
        state(WebSeedState::Banned { strikes: 3 }),
        serde_json::json!({"type": "banned", "strikes": 3})
    );
}

/// Every kind and reason has its own name in snake case.
#[test]
fn the_names_of_the_kinds_and_reasons_are_stable() {
    let names: Vec<String> = FAILURE_KINDS
        .iter()
        .map(|kind| {
            serde_json::to_value(kind)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        names,
        [
            "not_found",
            "wrong_size",
            "denied",
            "bad_status",
            "range_ignored",
            "wrong_range",
            "wrong_length",
            "encoded",
            "request",
            "timeout",
            "too_slow",
            "address_policy",
            "corrupt_piece",
            "download_limits"
        ]
    );
    let reasons: Vec<String> = [
        WebSeedDisabledReason::RangeIgnored,
        WebSeedDisabledReason::WrongRange,
        WebSeedDisabledReason::Denied,
        WebSeedDisabledReason::Encoded,
        WebSeedDisabledReason::AddressPolicy,
        WebSeedDisabledReason::NoFiles,
        WebSeedDisabledReason::InternalError,
    ]
    .iter()
    .map(|reason| {
        serde_json::to_value(reason)
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned()
    })
    .collect();
    assert_eq!(
        reasons,
        [
            "range_ignored",
            "wrong_range",
            "denied",
            "encoded",
            "address_policy",
            "no_files",
            "internal_error"
        ]
    );
}
