use super::*;

fn tracker_urls() -> Vec<Url> {
    return vec![
        Url::parse("http://first.example/announce").unwrap(),
        Url::parse("udp://second.example:6969/announce").unwrap(),
        Url::parse("https://third.example/announce").unwrap(),
    ];
}

fn scheduler(policy: TrackerPolicy) -> SchedulerState {
    let trackers = tracker_urls();
    return SchedulerState::new(TrackerSet::new(
        vec![trackers[..2].to_vec(), trackers[2..].to_vec()],
        policy,
    ));
}

fn live_stats(downloaded_bytes: u64, total_bytes: u64) -> TrackerCommsStats {
    return TrackerCommsStats {
        downloaded_bytes,
        total_bytes,
        torrent_state: TrackerCommsStatsState::Live,
        ..Default::default()
    };
}

fn control() -> TrackerControl {
    return TrackerControl {
        stop: CancellationToken::new(),
        done: CancellationToken::new(),
        download_completed: CancellationToken::new(),
        deadline: Arc::new(OnceLock::new()),
    };
}

impl SchedulerState {
    /// Test shorthand for "request built and the response succeeded": peeks the
    /// event and commits it immediately. Failure paths use `peek_event` directly.
    fn take_event(&mut self, index: usize) -> AnnounceEvent {
        let event = self.peek_event(index);
        let observed = self.observed_completion;
        self.commit_event(index, event, observed);
        return event;
    }

    /// Test shorthand for a successful retirement `stopped`.
    fn take_retirement_event(&mut self, index: usize) -> AnnounceEvent {
        self.commit_stopped(index);
        return AnnounceEvent::Stopped;
    }
}

struct FixedStats(TrackerCommsStats);

impl TorrentStatsProvider for FixedStats {
    fn get(&self) -> TrackerCommsStats {
        return self.0.clone();
    }
}

#[tokio::test]
async fn initializing_download_waits_for_live_remaining_bytes() {
    let provider = FixedStats(live_stats(0, 98_317));
    let mut initial = live_stats(0, 98_317);
    initial.torrent_state = TrackerCommsStatsState::Initializing;
    let control = control();
    let ready = wait_for_initial_stats(&provider, initial, &control);
    tokio::pin!(ready);
    assert!(futures::poll!(ready.as_mut()).is_pending());
    let stats = ready.await.unwrap();
    assert_eq!(stats.torrent_state, TrackerCommsStatsState::Live);
    assert_eq!(stats.get_left_to_download_bytes(), 98_317);
}

#[tokio::test]
async fn initializing_disk_seed_starts_complete_without_completed_event() {
    let provider = FixedStats(live_stats(98_317, 98_317));
    let mut initial = live_stats(0, 98_317);
    initial.torrent_state = TrackerCommsStatsState::Initializing;
    let stats = wait_for_initial_stats(&provider, initial, &control())
        .await
        .unwrap();
    assert_eq!(stats.get_left_to_download_bytes(), 0);
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe_download(&stats, false);
    assert_eq!(state.take_event(0), AnnounceEvent::Started);
    assert_eq!(state.take_event(0), AnnounceEvent::None);
}

#[tokio::test]
async fn unknown_magnet_stats_do_not_wait_for_initialization() {
    let mut initializing = live_stats(0, 98_317);
    initializing.torrent_state = TrackerCommsStatsState::Initializing;
    let provider = FixedStats(initializing);
    let control = control();
    let ready = wait_for_initial_stats(&provider, TrackerCommsStats::default(), &control);
    tokio::pin!(ready);
    let std::task::Poll::Ready(Some(stats)) = futures::poll!(ready.as_mut()) else {
        panic!("unknown magnet stats must be immediately ready");
    };
    assert_eq!(stats.torrent_state, TrackerCommsStatsState::None);
}

#[tokio::test]
async fn initializing_wait_is_cancelled_with_retained_control() {
    let mut initial = live_stats(0, 98_317);
    initial.torrent_state = TrackerCommsStatsState::Initializing;
    let provider = FixedStats(initial.clone());
    let control = control();
    let retained = control.clone();
    let ready = wait_for_initial_stats(&provider, initial, &control);
    tokio::pin!(ready);
    assert!(futures::poll!(ready.as_mut()).is_pending());
    retained.request_stop();
    assert!(ready.await.is_none());
}

#[tokio::test]
async fn initializing_wait_exits_when_paused() {
    let mut initial = live_stats(0, 98_317);
    initial.torrent_state = TrackerCommsStatsState::Initializing;
    let mut paused = initial.clone();
    paused.torrent_state = TrackerCommsStatsState::Paused;
    let provider = FixedStats(paused);
    assert!(
        wait_for_initial_stats(&provider, initial, &control())
            .await
            .is_none()
    );
}

#[tokio::test]
async fn unpause_announcer_must_survive_the_stale_paused_snapshot() {
    // Session::unpause builds the tracker announcer BEFORE handle.start() flips
    // the torrent Paused->Live, so the announcer's captured initial snapshot is
    // Paused even though the torrent is going Live. It must wait for Live, not
    // exit on the stale snapshot — exiting leaves the unpaused peer silent (it
    // never announces, so it never discovers anyone to download from).
    let mut initial = live_stats(0, 98_317);
    initial.torrent_state = TrackerCommsStatsState::Paused;
    let provider = FixedStats(live_stats(0, 98_317)); // handle.start made it Live
    let stats = wait_for_initial_stats(&provider, initial, &control())
        .await
        .expect("unpaused torrent's announcer died on the stale paused snapshot");
    assert_eq!(stats.torrent_state, TrackerCommsStatsState::Live);
}

#[test]
fn tracker_set_preserves_tier_order_and_policy() {
    let trackers = tracker_urls();
    let set = TrackerSet::new(
        vec![
            Vec::new(),
            trackers[..2].to_vec(),
            vec![trackers[0].clone(), trackers[2].clone()],
            vec![Url::parse("ftp://unsupported.example/announce").unwrap()],
        ],
        TrackerPolicy::Private,
    );
    assert_eq!(
        set.tiers(),
        &[trackers[..2].to_vec(), trackers[2..].to_vec()]
    );
    assert_eq!(set.policy(), TrackerPolicy::Private);
}

#[test]
fn tracker_set_discards_empty_and_unsupported_tiers() {
    let set = TrackerSet::new(
        vec![
            Vec::new(),
            vec![Url::parse("ftp://unsupported.example/announce").unwrap()],
        ],
        TrackerPolicy::Public,
    );
    assert!(set.tiers().is_empty());
}

#[test]
fn public_cycles_restart_at_first_tier() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.record_success(2);
    assert_eq!(state.candidates(), VecDeque::from([0, 1, 2]));
    assert_eq!(state.active, Some(2));
}

#[test]
fn private_cycles_retain_active_before_fallback() {
    let mut state = scheduler(TrackerPolicy::Private);
    state.record_success(2);
    let mut candidates = state.candidates();
    assert_eq!(candidates.pop_front(), Some(2));
    assert_eq!(candidates, VecDeque::from([0, 1]));
    assert_eq!(state.active, Some(2));
}

#[test]
fn successful_tracker_is_promoted_within_its_tier() {
    let mut state = scheduler(TrackerPolicy::Public);
    assert!(state.record_success(1));
    assert_eq!(state.tiers, vec![vec![1, 0], vec![2]]);
    assert_eq!(state.candidates(), VecDeque::from([1, 0, 2]));
    assert!(!state.record_success(1));
    state.record_success(2);
    assert_eq!(state.tiers, vec![vec![1, 0], vec![2]]);
}

#[test]
fn each_participating_tracker_starts_once() {
    let mut state = scheduler(TrackerPolicy::Public);
    for index in 0..3 {
        assert_eq!(state.take_event(index), AnnounceEvent::Started);
        assert_eq!(state.take_event(index), AnnounceEvent::None);
        assert_eq!(state.take_event(index), AnnounceEvent::None);
    }
}

#[test]
fn unknown_zero_stats_are_not_completed() {
    let stats = TrackerCommsStats::default();
    assert!(!stats.is_completed());
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe(&stats);
    assert_eq!(state.take_event(0), AnnounceEvent::Started);
    state.observe(&stats);
    assert_eq!(state.next_completion(), None);
    assert_eq!(state.take_event(0), AnnounceEvent::None);
    assert!(!state.observed_incomplete);
}

#[test]
fn initial_seeds_do_not_send_completed() {
    let mut state = scheduler(TrackerPolicy::Private);
    state.observe(&live_stats(100, 100));
    assert_eq!(state.take_event(0), AnnounceEvent::Started);
    for stats in [live_stats(100, 100), live_stats(120, 100)] {
        assert!(stats.is_completed());
        state.observe(&stats);
        assert_eq!(state.next_completion(), None);
        assert_eq!(state.take_event(0), AnnounceEvent::None);
    }
}

#[test]
fn initialization_to_initial_seed_does_not_send_completed() {
    let mut state = scheduler(TrackerPolicy::Private);
    let mut stats = live_stats(0, 100);
    stats.torrent_state = TrackerCommsStatsState::Initializing;
    state.observe(&stats);
    state.take_event(0);
    state.observe(&live_stats(100, 100));
    assert!(!state.observed_incomplete);
    assert_eq!(state.next_completion(), None);
    assert_eq!(state.take_event(0), AnnounceEvent::None);
}

#[test]
fn explicit_download_completion_covers_transfer_before_first_live_poll() {
    let mut state = scheduler(TrackerPolicy::Private);
    let mut stats = live_stats(0, 100);
    stats.torrent_state = TrackerCommsStatsState::Initializing;
    state.observe(&stats);
    state.take_event(0);
    state.record_success(0);
    state.observe(&live_stats(100, 100));
    state.record_download_completion();
    assert_eq!(state.take_event(0), AnnounceEvent::Completed);
    state.record_download_completion();
    assert_eq!(state.take_event(0), AnnounceEvent::None);
}

#[test]
fn verified_session_download_covers_first_completed_live_snapshot() {
    let mut state = scheduler(TrackerPolicy::Private);
    let mut stats = live_stats(0, 100);
    stats.torrent_state = TrackerCommsStatsState::Initializing;
    state.observe_download(&stats, false);
    state.take_event(0);
    state.record_success(0);
    state.observe_download(&live_stats(100, 100), true);
    assert_eq!(state.take_event(0), AnnounceEvent::Completed);
    state.observe_download(&live_stats(100, 100), true);
    assert_eq!(state.take_event(0), AnnounceEvent::None);
}

#[test]
fn session_download_completion_before_participation_follows_started() {
    let mut state = scheduler(TrackerPolicy::Private);
    state.observe_download(&live_stats(100, 100), true);
    assert_eq!(state.next_completion(), None);
    assert_eq!(state.take_event(0), AnnounceEvent::Started);
    state.record_success(0);
    assert_eq!(state.next_completion(), Some(0));
    assert_eq!(state.take_event(0), AnnounceEvent::Completed);
    assert_eq!(state.take_event(1), AnnounceEvent::Started);
    assert_eq!(state.take_event(1), AnnounceEvent::None);
}

#[test]
fn initialization_and_unknown_totals_do_not_complete_from_session_flag() {
    let mut state = scheduler(TrackerPolicy::Private);
    let mut stats = live_stats(100, 100);
    stats.torrent_state = TrackerCommsStatsState::Initializing;
    state.take_event(0);
    state.observe_download(&stats, true);
    state.observe_download(&live_stats(0, 0), true);
    assert_eq!(state.next_completion(), None);
    assert_eq!(state.take_event(0), AnnounceEvent::None);
}

#[test]
fn legacy_stats_provider_has_no_session_download() {
    assert!(!().downloaded_in_session());
}

#[test]
fn legacy_stats_providers_are_not_partial_seeds() {
    assert!(!().is_partial_seed());
    assert!(!FixedStats(live_stats(40, 100)).is_partial_seed());
}

#[test]
fn initial_partial_seed_participates_without_started_or_completed_events() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        state.partial_seed = true;
        let stats = live_stats(40, 100);
        state.observe_download(&stats, true);
        assert_eq!(state.take_event(0), AnnounceEvent::Paused);
        assert!(state.trackers[0].started);
        assert!(!state.trackers[0].completed);
        assert!(!state.observed_completion);
        assert_eq!(state.next_completion(), None);
        assert_eq!(stats.get_left_to_download_bytes(), 60);
    }
}

#[test]
fn downloading_to_partial_seed_keeps_real_remaining_bytes() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        state.observe_download(&live_stats(20, 100), true);
        assert_eq!(state.take_event(0), AnnounceEvent::Started);
        state.record_success(0);
        state.partial_seed = true;
        let stats = live_stats(40, 100);
        state.observe_download(&stats, true);
        assert_eq!(state.take_event(0), AnnounceEvent::Paused);
        assert_eq!(state.next_completion(), None);
        assert!(!state.observed_completion);
        assert!(!state.trackers[0].completed);
        assert_eq!(stats.get_left_to_download_bytes(), 60);
    }
}

#[test]
fn repeated_partial_announces_always_pause_without_completing() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        state.partial_seed = true;
        for _ in 0..8 {
            state.observe_download(&live_stats(40, 100), true);
            assert_eq!(state.take_event(0), AnnounceEvent::Paused);
            state.record_success(0);
            assert_eq!(state.next_completion(), None);
            assert!(!state.observed_completion);
            assert!(!state.trackers[0].completed);
        }
    }
}

#[test]
fn partial_seed_resumes_downloading_then_completes_once() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        state.partial_seed = true;
        state.observe_download(&live_stats(40, 100), true);
        assert_eq!(state.take_event(0), AnnounceEvent::Paused);
        state.record_success(0);
        state.partial_seed = false;
        state.observe_download(&live_stats(60, 100), true);
        assert_eq!(state.take_event(0), AnnounceEvent::None);
        assert_eq!(state.next_completion(), None);
        state.observe_download(&live_stats(100, 100), true);
        assert_eq!(state.next_completion(), Some(0));
        assert_eq!(state.take_event(0), AnnounceEvent::Completed);
        state.observe_download(&live_stats(100, 100), true);
        assert_eq!(state.next_completion(), None);
        assert_eq!(state.take_event(0), AnnounceEvent::None);
        assert_eq!(
            state.take_shutdown_events(),
            vec![(tracker_urls()[0].clone(), vec![AnnounceEvent::Stopped])]
        );
    }
}

#[test]
fn public_partial_seed_pauses_after_switching_trackers() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.partial_seed = true;
    state.observe_download(&live_stats(40, 100), true);
    for index in [0, 2, 1, 0] {
        assert_eq!(state.take_event(index), AnnounceEvent::Paused);
        state.record_success(index);
        assert!(state.trackers[index].started);
        assert_eq!(state.next_completion(), None);
    }
}

#[test]
fn private_partial_seed_pauses_on_fallback_and_reactivation() {
    let mut state = scheduler(TrackerPolicy::Private);
    state.partial_seed = true;
    state.observe_download(&live_stats(40, 100), true);
    assert_eq!(state.take_event(0), AnnounceEvent::Paused);
    state.record_success(0);
    assert!(state.retire_private(0));
    assert_eq!(state.take_retirement_event(0), AnnounceEvent::Stopped);
    assert_eq!(state.take_event(2), AnnounceEvent::Paused);
    state.record_success(2);
    assert!(state.retire_private(2));
    assert_eq!(state.take_retirement_event(2), AnnounceEvent::Stopped);
    assert_eq!(state.take_event(0), AnnounceEvent::Paused);
    state.record_success(0);
    assert!(!state.trackers[0].stopped);
    assert_eq!(state.next_completion(), None);
    assert_eq!(
        state.take_shutdown_events(),
        vec![(tracker_urls()[0].clone(), vec![AnnounceEvent::Stopped])]
    );
}

#[test]
fn partial_seed_stop_is_stopped_once_without_selected_completion() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        state.partial_seed = true;
        state.observe_download(&live_stats(40, 100), true);
        assert_eq!(state.take_event(0), AnnounceEvent::Paused);
        state.record_success(0);
        let control = control();
        control.notify_download_completed();
        state.observe_download(
            &live_stats(40, 100),
            control.download_completed.is_cancelled(),
        );
        assert!(!state.observed_completion);
        assert_eq!(
            state.take_shutdown_events(),
            vec![(tracker_urls()[0].clone(), vec![AnnounceEvent::Stopped])]
        );
        assert!(state.take_shutdown_events().is_empty());
    }
}

#[test]
fn partial_seed_does_not_consume_pending_full_completion() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        state.observe_download(&live_stats(40, 100), true);
        state.take_event(0);
        state.record_success(0);
        state.observe_download(&live_stats(100, 100), true);
        assert_eq!(state.next_completion(), Some(0));
        state.partial_seed = true;
        assert_eq!(state.next_completion(), None);
        assert_eq!(state.take_event(0), AnnounceEvent::Paused);
        assert!(!state.trackers[0].completed);
        assert!(state.trackers[0].completion_pending);
        state.partial_seed = false;
        assert_eq!(state.next_completion(), Some(0));
        assert_eq!(state.take_event(0), AnnounceEvent::Completed);
        assert_eq!(state.take_event(0), AnnounceEvent::None);
    }
}

#[test]
fn partial_seed_udp_uses_none_and_preserves_lifecycle_event_numbers() {
    for (event, expected) in [
        (AnnounceEvent::None, 0),
        (AnnounceEvent::Completed, 1),
        (AnnounceEvent::Started, 2),
        (AnnounceEvent::Stopped, 3),
        (AnnounceEvent::Paused, 0),
    ] {
        assert_eq!(event.udp_event(), expected);
    }
}

#[test]
fn partial_seed_http_paused_preserves_other_events_and_total_left() {
    let info_hash = Id20::new([7; 20]);
    let peer_id = Id20::new([8; 20]);
    for (event, expected) in [
        (AnnounceEvent::None, None),
        (AnnounceEvent::Started, Some("started")),
        (AnnounceEvent::Completed, Some("completed")),
        (AnnounceEvent::Stopped, Some("stopped")),
        (AnnounceEvent::Paused, Some("paused")),
    ] {
        let request = tracker_comms_http::TrackerRequest {
            info_hash: &info_hash,
            peer_id: &peer_id,
            event: event.http_event(),
            port: 6881,
            uploaded: 11,
            downloaded: 40,
            left: 60,
            compact: true,
            no_peer_id: false,
            ip: None,
            numwant: None,
            key: Some(42),
            trackerid: None,
        };
        let query = request.as_querystring();
        let parameters = url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(parameters.get("event").map(String::as_str), expected);
        assert_eq!(parameters["left"], "60");
        assert_eq!(parameters["downloaded"], "40");
        assert_eq!(parameters["uploaded"], "11");
        assert_eq!(parameters["port"], "6881");
        assert_eq!(parameters["key"], "42");
    }
}

#[test]
fn partial_seed_udp_wire_has_no_new_event_code_and_keeps_total_left() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.partial_seed = true;
    let stats = live_stats(40, 100);
    state.observe_download(&stats, true);
    let request = tracker_comms_udp::Request::Announce(
        5,
        tracker_comms_udp::AnnounceFields {
            info_hash: Id20::new([7; 20]),
            peer_id: Id20::new([8; 20]),
            downloaded: stats.downloaded_bytes,
            left: stats.get_left_to_download_bytes(),
            uploaded: stats.uploaded_bytes,
            event: state.take_event(0).udp_event(),
            key: 42,
            port: 6881,
        },
    );
    let mut packet = [0u8; 98];
    assert_eq!(request.serialize(9, &mut packet).unwrap(), 98);
    assert_eq!(&packet[56..64], &40u64.to_be_bytes());
    assert_eq!(&packet[64..72], &60u64.to_be_bytes());
    assert_eq!(&packet[80..84], &0u32.to_be_bytes());
    assert_eq!(&packet[96..98], &6881u16.to_be_bytes());
}

#[test]
fn download_transition_sends_completed_once() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe(&live_stats(50, 100));
    assert_eq!(state.take_event(0), AnnounceEvent::Started);
    state.observe(&live_stats(100, 100));
    assert_eq!(state.next_completion(), Some(0));
    assert_eq!(state.take_event(0), AnnounceEvent::Completed);
    assert_eq!(state.take_event(0), AnnounceEvent::None);
    state.observe(&live_stats(50, 100));
    state.observe(&live_stats(100, 100));
    assert_eq!(state.next_completion(), None);
    assert_eq!(state.take_event(0), AnnounceEvent::None);
}

#[test]
fn completion_waits_for_known_nonzero_total() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe(&live_stats(0, 0));
    state.take_event(0);
    state.observe(&live_stats(42, 0));
    state.observe(&live_stats(42, 42));
    assert_eq!(state.next_completion(), None);
    assert!(!state.observed_incomplete);
}

#[test]
fn unknown_stats_do_not_erase_download_transition() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe(&live_stats(50, 100));
    state.take_event(0);
    state.observe(&TrackerCommsStats::default());
    state.observe(&live_stats(100, 100));
    assert_eq!(state.take_event(0), AnnounceEvent::Completed);
}

#[test]
fn completed_is_only_sent_to_transition_participants() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe(&live_stats(50, 100));
    state.take_event(0);
    state.observe(&live_stats(100, 100));
    assert_eq!(state.take_event(0), AnnounceEvent::Completed);
    assert_eq!(state.take_event(1), AnnounceEvent::Started);
    state.observe(&live_stats(100, 100));
    assert_eq!(state.take_event(1), AnnounceEvent::None);
    assert_eq!(state.next_completion(), None);
}

#[test]
fn every_transition_participant_completes_once() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe(&live_stats(50, 100));
    state.take_event(0);
    state.take_event(1);
    state.observe(&live_stats(100, 100));
    assert_eq!(state.next_completion(), Some(0));
    assert_eq!(state.take_event(0), AnnounceEvent::Completed);
    assert_eq!(state.next_completion(), Some(1));
    assert_eq!(state.take_event(1), AnnounceEvent::Completed);
    assert_eq!(state.next_completion(), None);
    assert!(!state.trackers[2].completed);
}

#[test]
fn seed_can_complete_after_a_real_download_transition() {
    let mut state = scheduler(TrackerPolicy::Private);
    state.observe(&live_stats(100, 100));
    state.take_event(0);
    state.record_success(0);
    state.observe(&live_stats(50, 100));
    state.observe(&live_stats(100, 100));
    assert_eq!(state.take_event(0), AnnounceEvent::Completed);
}

#[test]
fn private_completion_only_targets_the_active_tracker() {
    let mut state = scheduler(TrackerPolicy::Private);
    state.observe(&live_stats(50, 100));
    state.take_event(0);
    state.record_success(0);
    state.take_event(1);
    state.record_success(1);
    state.observe(&live_stats(100, 100));
    assert!(!state.trackers[0].completion_pending);
    assert_eq!(state.next_completion(), Some(1));
    assert_eq!(state.take_event(1), AnnounceEvent::Completed);
    assert_eq!(state.next_completion(), None);
    assert!(!state.trackers[0].completed);
}

#[test]
fn private_failover_clears_old_pending_completion() {
    let mut state = scheduler(TrackerPolicy::Private);
    state.observe(&live_stats(50, 100));
    state.take_event(0);
    state.record_success(0);
    state.observe(&live_stats(100, 100));
    assert_eq!(state.next_completion(), Some(0));
    assert!(state.retire_private(0));
    assert_eq!(state.next_completion(), None);
    state.take_event(1);
    state.record_success(1);
    assert_eq!(state.next_completion(), Some(1));
    assert!(!state.trackers[0].completion_pending);
    assert!(!state.trackers[0].completed);
    assert_eq!(state.take_event(1), AnnounceEvent::Completed);
    assert_eq!(state.next_completion(), None);
}

#[test]
fn private_completion_does_not_repeat_after_failover() {
    let mut state = scheduler(TrackerPolicy::Private);
    state.observe(&live_stats(50, 100));
    state.take_event(0);
    state.record_success(0);
    state.observe(&live_stats(100, 100));
    assert_eq!(state.take_event(0), AnnounceEvent::Completed);
    assert!(state.retire_private(0));
    state.take_event(1);
    state.record_success(1);
    state.observe_download(&live_stats(100, 100), true);
    assert_eq!(state.next_completion(), None);
    assert_eq!(state.take_event(1), AnnounceEvent::None);
}

#[test]
fn private_switch_back_restarts_activation_without_repeating_completion() {
    let mut state = scheduler(TrackerPolicy::Private);
    state.observe(&live_stats(50, 100));
    assert_eq!(state.take_event(0), AnnounceEvent::Started);
    state.record_success(0);
    assert_eq!(state.take_event(0), AnnounceEvent::None);
    state.observe(&live_stats(100, 100));
    assert_eq!(state.take_event(0), AnnounceEvent::Completed);
    assert!(state.retire_private(0));
    assert_eq!(state.take_retirement_event(0), AnnounceEvent::Stopped);
    assert!(state.trackers[0].stopped);

    assert_eq!(state.take_event(1), AnnounceEvent::Started);
    state.record_success(1);
    assert_eq!(state.take_event(1), AnnounceEvent::None);
    assert!(state.retire_private(1));
    assert_eq!(state.take_retirement_event(1), AnnounceEvent::Stopped);

    assert_eq!(state.take_event(0), AnnounceEvent::Started);
    assert!(!state.trackers[0].stopped);
    assert_eq!(state.take_event(0), AnnounceEvent::None);
    state.record_success(0);
    state.observe_download(&live_stats(100, 100), true);
    assert!(state.trackers[0].completed);
    assert_eq!(state.next_completion(), None);
    assert_eq!(state.take_event(0), AnnounceEvent::None);
    assert_eq!(
        state.take_shutdown_events(),
        vec![(tracker_urls()[0].clone(), vec![AnnounceEvent::Stopped])]
    );
    assert!(state.take_shutdown_events().is_empty());
}

#[test]
fn private_retirement_is_once_and_excluded_from_final_stop() {
    let mut state = scheduler(TrackerPolicy::Private);
    state.take_event(0);
    state.record_success(0);
    assert!(state.retire_private(0));
    assert!(!state.retire_private(0));
    assert_eq!(state.take_retirement_event(0), AnnounceEvent::Stopped);
    state.take_event(1);
    state.record_success(1);
    assert_eq!(state.take_stopped(), vec![tracker_urls()[1].clone()]);
    assert!(state.take_stopped().is_empty());
}

#[test]
fn pending_private_retirement_is_included_in_final_stop() {
    let mut state = scheduler(TrackerPolicy::Private);
    state.take_event(0);
    state.record_success(0);
    assert!(state.retire_private(0));
    assert_eq!(state.take_stopped(), vec![tracker_urls()[0].clone()]);
    assert!(state.take_stopped().is_empty());
}

#[test]
fn public_failure_does_not_retire_other_trackers() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.take_event(0);
    state.record_success(0);
    assert!(!state.retire_private(0));
    assert_eq!(state.active, Some(0));
    assert_eq!(state.take_stopped(), vec![tracker_urls()[0].clone()]);
}

#[test]
fn stopped_is_once_and_only_for_participating_trackers() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.take_event(0);
    state.take_event(2);
    let trackers = tracker_urls();
    assert_eq!(
        state.take_stopped(),
        vec![trackers[0].clone(), trackers[2].clone()]
    );
    assert!(state.take_stopped().is_empty());
}

#[test]
fn graceful_stop_drains_fresh_completion_before_stopped() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe(&live_stats(0, 98_317));
    state.take_event(0);
    state.take_event(1);
    state.observe_download(&live_stats(98_317, 98_317), true);
    let trackers = tracker_urls();
    assert_eq!(
        state.take_shutdown_events(),
        vec![
            (
                trackers[0].clone(),
                vec![AnnounceEvent::Completed, AnnounceEvent::Stopped],
            ),
            (
                trackers[1].clone(),
                vec![AnnounceEvent::Completed, AnnounceEvent::Stopped],
            ),
        ]
    );
    assert!(state.take_shutdown_events().is_empty());
}

#[test]
fn graceful_stop_catches_first_completed_live_snapshot() {
    let mut state = scheduler(TrackerPolicy::Private);
    let mut initializing = live_stats(0, 98_317);
    initializing.torrent_state = TrackerCommsStatsState::Initializing;
    state.observe(&initializing);
    state.take_event(0);
    state.record_success(0);
    state.observe_download(&live_stats(98_317, 98_317), true);
    assert_eq!(
        state.take_shutdown_events(),
        vec![(
            tracker_urls()[0].clone(),
            vec![AnnounceEvent::Completed, AnnounceEvent::Stopped],
        )]
    );
}

#[test]
fn graceful_stop_does_not_complete_initial_seeds() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe_download(&live_stats(98_317, 98_317), false);
    state.take_event(0);
    state.observe_download(&live_stats(98_317, 98_317), false);
    assert_eq!(
        state.take_shutdown_events(),
        vec![(tracker_urls()[0].clone(), vec![AnnounceEvent::Stopped])]
    );
}

#[test]
fn graceful_stop_does_not_repeat_completed() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe(&live_stats(0, 98_317));
    state.take_event(0);
    state.observe_download(&live_stats(98_317, 98_317), true);
    assert_eq!(state.take_event(0), AnnounceEvent::Completed);
    state.observe_download(&live_stats(98_317, 98_317), true);
    assert_eq!(
        state.take_shutdown_events(),
        vec![(tracker_urls()[0].clone(), vec![AnnounceEvent::Stopped])]
    );
}

#[test]
fn graceful_private_stop_does_not_revive_retired_trackers_for_completion() {
    let mut state = scheduler(TrackerPolicy::Private);
    state.observe(&live_stats(0, 98_317));
    state.take_event(0);
    state.record_success(0);
    state.retire_private(0);
    state.take_retirement_event(0);
    state.take_event(1);
    state.record_success(1);
    state.observe_download(&live_stats(98_317, 98_317), true);
    assert_eq!(
        state.take_shutdown_events(),
        vec![(
            tracker_urls()[1].clone(),
            vec![AnnounceEvent::Completed, AnnounceEvent::Stopped],
        )]
    );
    assert!(!state.trackers[0].completed);
}

#[test]
fn udp_resolution_retains_one_address_per_family() {
    let first_ipv4: SocketAddr = "127.0.0.1:6969".parse().unwrap();
    let second_ipv4: SocketAddr = "127.0.0.2:6969".parse().unwrap();
    let first_ipv6: SocketAddr = "[::1]:6969".parse().unwrap();
    let second_ipv6: SocketAddr = "[::2]:6969".parse().unwrap();
    assert_eq!(
        udp_tracker_addresses([first_ipv6, first_ipv6, second_ipv6, first_ipv4, second_ipv4,]),
        vec![first_ipv4, first_ipv6]
    );
}

#[test]
fn udp_resolution_preserves_single_family_and_empty_results() {
    let ipv4: SocketAddr = "127.0.0.1:6969".parse().unwrap();
    let ipv6: SocketAddr = "[::1]:6969".parse().unwrap();
    assert_eq!(udp_tracker_addresses([ipv4, ipv4]), vec![ipv4]);
    assert_eq!(udp_tracker_addresses([ipv6, ipv6]), vec![ipv6]);
    assert!(udp_tracker_addresses([]).is_empty());
}

#[test]
fn tracker_change_precedes_new_peers_in_the_same_queue() {
    let mut state = scheduler(TrackerPolicy::Private);
    let trackers = tracker_urls();
    let first_peer = "127.0.0.1:1000".parse().unwrap();
    let second_peer = "127.0.0.1:2000".parse().unwrap();
    assert_eq!(
        state.success_messages(0, vec![first_peer, second_peer]),
        VecDeque::from([
            TrackerMessage::TrackerChanged(trackers[0].clone()),
            TrackerMessage::Peer(first_peer),
            TrackerMessage::Peer(second_peer),
        ])
    );
    assert_eq!(
        state.success_messages(0, vec![first_peer]),
        VecDeque::from([TrackerMessage::Peer(first_peer)])
    );
    assert_eq!(
        state.success_messages(2, vec![second_peer]),
        VecDeque::from([
            TrackerMessage::TrackerChanged(trackers[2].clone()),
            TrackerMessage::Peer(second_peer),
        ])
    );
}

#[test]
fn tracker_change_is_emitted_even_for_an_empty_peer_response() {
    let mut state = scheduler(TrackerPolicy::Private);
    let trackers = tracker_urls();
    assert_eq!(
        state.success_messages(0, Vec::new()),
        VecDeque::from([TrackerMessage::TrackerChanged(trackers[0].clone())])
    );
    assert!(state.success_messages(0, Vec::new()).is_empty());
}

#[test]
fn remaining_bytes_saturate() {
    assert_eq!(live_stats(120, 100).get_left_to_download_bytes(), 0);
    assert_eq!(live_stats(50, 100).get_left_to_download_bytes(), 50);
    assert_eq!(live_stats(0, 0).get_left_to_download_bytes(), 0);
}

#[test]
fn cloned_controls_share_one_shutdown_deadline() {
    let control = control();
    let cloned = control.clone();
    let deadline = control.request_stop();
    assert!(cloned.stop.is_cancelled());
    assert_eq!(cloned.request_stop(), deadline);
    assert_eq!(control.deadline.get(), Some(&deadline));
}

#[test]
fn cloned_controls_share_explicit_completion_notification() {
    let control = control();
    let cloned = control.clone();
    control.notify_download_completed();
    assert!(cloned.download_completed.is_cancelled());
    cloned.notify_download_completed();
    assert!(!control.stop.is_cancelled());
}

#[test]
fn unpolled_stream_drop_requests_shutdown() {
    let control = control();
    let guard = StopOnDrop(control.clone());
    let stream = async_stream::stream! {
        let _guard = guard;
        yield TrackerMessage::Peer("127.0.0.1:1000".parse().unwrap());
    };
    drop(stream);
    assert!(control.stop.is_cancelled());
    assert!(control.deadline.get().is_some());
}

#[tokio::test]
async fn already_finished_stop_is_idempotent() {
    let control = control();
    control.done.cancel();
    assert!(control.stop().await);
    assert!(control.clone().stop().await);
}

fn bep31_failure(retry: Option<TrackerRetry>) -> anyhow::Error {
    return anyhow::Error::new(TrackerFailure {
        reason: "tracker temporarily unavailable".to_owned(),
        retry,
    })
    .context("tracker request failed");
}

#[test]
fn bep31_delay_excludes_active_candidates_until_deadline() {
    let delay = Duration::from_secs(3600);
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        for active in 0..3 {
            let mut state = scheduler(policy);
            state.record_success(active);
            let original_candidates = state.candidates();
            let earliest_deadline = Instant::now() + delay;
            state.record_failure(active, &bep31_failure(Some(TrackerRetry::After(delay))));
            assert!(state.trackers[active].retry_at.unwrap() >= earliest_deadline);
            assert!(!state.trackers[active].disabled);
            assert!(!state.is_ready(active));
            assert_eq!(state.active, Some(active));
            assert_eq!(
                state.candidates(),
                original_candidates
                    .iter()
                    .copied()
                    .filter(|index| *index != active)
                    .collect::<VecDeque<_>>()
            );
            state.trackers[active].retry_at = Some(Instant::now());
            assert!(state.is_ready(active));
            assert_eq!(state.candidates(), original_candidates);
        }
    }
}

#[test]
fn bep31_delay_defers_completion_without_consuming_it() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        state.observe(&live_stats(50, 100));
        assert_eq!(state.take_event(0), AnnounceEvent::Started);
        state.record_success(0);
        state.observe(&live_stats(100, 100));
        assert_eq!(state.next_completion(), Some(0));
        state.record_failure(
            0,
            &bep31_failure(Some(TrackerRetry::After(Duration::from_secs(3600)))),
        );
        assert_eq!(state.next_completion(), None);
        assert!(state.trackers[0].completion_pending);
        assert!(!state.trackers[0].completed);
        assert!(!state.candidates().contains(&0));
        state.trackers[0].retry_at = Some(Instant::now() - Duration::from_secs(1));
        assert_eq!(state.next_completion(), Some(0));
        assert_eq!(state.take_event(0), AnnounceEvent::Completed);
        assert_eq!(state.next_completion(), None);
        assert_eq!(state.take_event(0), AnnounceEvent::None);
    }
}

#[test]
fn bep31_delay_defers_shutdown_completion_and_stop_until_deadline() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        state.observe(&live_stats(50, 100));
        state.take_event(0);
        state.record_success(0);
        state.observe(&live_stats(100, 100));
        state.record_failure(
            0,
            &bep31_failure(Some(TrackerRetry::After(Duration::from_secs(3600)))),
        );
        for _ in 0..2 {
            assert!(state.take_shutdown_events().is_empty());
            assert!(state.trackers[0].completion_pending);
            assert!(!state.trackers[0].completed);
            assert!(!state.trackers[0].stopped);
        }
        state.trackers[0].retry_at = Some(Instant::now());
        assert_eq!(
            state.take_shutdown_events(),
            vec![(
                tracker_urls()[0].clone(),
                vec![AnnounceEvent::Completed, AnnounceEvent::Stopped],
            )]
        );
        assert!(state.take_shutdown_events().is_empty());
    }
}

#[test]
fn bep31_delay_defers_direct_stop_until_deadline() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        state.take_event(0);
        state.record_success(0);
        state.record_failure(
            0,
            &bep31_failure(Some(TrackerRetry::After(Duration::from_secs(3600)))),
        );
        assert!(state.take_stopped().is_empty());
        assert!(!state.trackers[0].stopped);
        state.trackers[0].retry_at = Some(Instant::now());
        assert_eq!(state.take_stopped(), vec![tracker_urls()[0].clone()]);
        assert!(state.take_stopped().is_empty());
    }
}

#[test]
fn bep31_delayed_active_tracker_does_not_block_fallback() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        state.observe(&live_stats(50, 100));
        state.take_event(0);
        state.record_success(0);
        state.record_failure(
            0,
            &bep31_failure(Some(TrackerRetry::After(Duration::from_secs(3600)))),
        );
        let retry_at = state.trackers[0].retry_at;
        assert_eq!(state.candidates(), VecDeque::from([1, 2]));
        assert!(state.is_ready(1));
        assert_eq!(state.take_event(1), AnnounceEvent::Started);
        assert!(state.record_success(1));
        assert_eq!(state.active, Some(1));
        assert_eq!(state.candidates(), VecDeque::from([1, 2]));
        assert_eq!(state.trackers[0].retry_at, retry_at);
        assert!(!state.is_ready(0));
        state.observe(&live_stats(100, 100));
        assert_eq!(state.next_completion(), Some(1));
        assert_eq!(
            state.take_shutdown_events(),
            vec![(
                tracker_urls()[1].clone(),
                vec![AnnounceEvent::Completed, AnnounceEvent::Stopped],
            )]
        );
        assert!(!state.trackers[0].completed);
        assert!(!state.trackers[0].stopped);
    }
}

#[test]
fn bep31_never_permanently_excludes_active_completion_and_shutdown() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        state.observe(&live_stats(50, 100));
        state.take_event(0);
        state.record_success(0);
        state.observe(&live_stats(100, 100));
        state.record_failure(0, &bep31_failure(Some(TrackerRetry::Never)));
        assert!(state.trackers[0].disabled);
        assert_eq!(state.active, Some(0));
        for retry_at in [
            Some(Instant::now() + Duration::from_secs(3600)),
            Some(Instant::now() - Duration::from_secs(1)),
            None,
        ] {
            state.trackers[0].retry_at = retry_at;
            assert!(!state.is_ready(0));
            assert_eq!(state.candidates(), VecDeque::from([1, 2]));
            assert_eq!(state.next_completion(), None);
            assert!(state.take_stopped().is_empty());
            assert!(state.take_shutdown_events().is_empty());
            assert!(state.trackers[0].completion_pending);
            assert!(!state.trackers[0].completed);
            assert!(!state.trackers[0].stopped);
        }
        state.record_success(0);
        assert!(state.trackers[0].disabled);
        assert!(!state.is_ready(0));
        assert_eq!(state.next_completion(), None);
        assert!(state.take_shutdown_events().is_empty());
    }
}

#[test]
fn bep31_never_does_not_disable_other_fallback_tiers() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        state.observe(&live_stats(50, 100));
        state.take_event(0);
        state.record_success(0);
        state.record_failure(0, &bep31_failure(Some(TrackerRetry::Never)));
        assert_eq!(state.candidates(), VecDeque::from([1, 2]));
        assert!(state.is_ready(2));
        assert_eq!(state.take_event(2), AnnounceEvent::Started);
        assert!(state.record_success(2));
        assert_eq!(state.active, Some(2));
        assert_eq!(
            state.candidates(),
            match policy {
                TrackerPolicy::Public => VecDeque::from([1, 2]),
                TrackerPolicy::Private => VecDeque::from([2, 1]),
            }
        );
        state.observe(&live_stats(100, 100));
        assert_eq!(state.next_completion(), Some(2));
        assert_eq!(
            state.take_shutdown_events(),
            vec![(
                tracker_urls()[2].clone(),
                vec![AnnounceEvent::Completed, AnnounceEvent::Stopped],
            )]
        );
        assert!(state.trackers[0].disabled);
        assert!(!state.trackers[0].completed);
        assert!(!state.trackers[0].stopped);
        assert!(state.take_shutdown_events().is_empty());
    }
}

#[test]
fn bep31_ordinary_failures_preserve_existing_scheduling() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        for error in [
            anyhow::anyhow!("temporary transport error"),
            bep31_failure(None),
        ] {
            let mut state = scheduler(policy);
            state.observe(&live_stats(50, 100));
            state.take_event(1);
            state.record_success(1);
            state.observe(&live_stats(100, 100));
            let original_candidates = state.candidates();
            state.record_failure(1, &error);
            assert_eq!(state.active, Some(1));
            assert_eq!(state.trackers[1].retry_at, None);
            assert!(!state.trackers[1].disabled);
            assert!(state.is_ready(1));
            assert_eq!(state.candidates(), original_candidates);
            assert_eq!(state.next_completion(), Some(1));
            assert_eq!(
                state.take_shutdown_events(),
                vec![(
                    tracker_urls()[1].clone(),
                    vec![AnnounceEvent::Completed, AnnounceEvent::Stopped],
                )]
            );
            assert!(state.take_shutdown_events().is_empty());
        }
    }
}

#[test]
fn bep31_ordinary_failures_do_not_clear_existing_retry_restrictions() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        for error in [
            anyhow::anyhow!("temporary transport error"),
            bep31_failure(None),
        ] {
            let mut state = scheduler(policy);
            state.record_success(0);
            state.record_failure(
                0,
                &bep31_failure(Some(TrackerRetry::After(Duration::from_secs(3600)))),
            );
            let retry_at = state.trackers[0].retry_at;
            state.record_failure(0, &error);
            assert_eq!(state.trackers[0].retry_at, retry_at);
            assert!(!state.is_ready(0));
            assert_eq!(state.candidates(), VecDeque::from([1, 2]));
            state.record_failure(0, &bep31_failure(Some(TrackerRetry::Never)));
            state.record_failure(0, &error);
            assert!(state.trackers[0].disabled);
            state.trackers[0].retry_at = Some(Instant::now());
            assert!(!state.is_ready(0));
            assert_eq!(state.candidates(), VecDeque::from([1, 2]));
        }
    }
}

// Events are committed only when the announce succeeds (M4). Failure paths are
// modelled by calling `peek_event`, `record_failure` (and `defer_completion` for
// dedicated completion requests) and not calling `commit_event`.

fn failures() -> [anyhow::Error; 3] {
    return [
        anyhow::anyhow!("HTTP 500"),
        bep31_failure(None),
        bep31_failure(Some(TrackerRetry::After(Duration::from_millis(1)))),
    ];
}

#[test]
fn peek_event_does_not_mutate_state() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        for _ in 0..3 {
            assert_eq!(state.peek_event(0), AnnounceEvent::Started);
        }
        assert!(!state.trackers[0].started);
        state.partial_seed = true;
        assert_eq!(state.peek_event(0), AnnounceEvent::Paused);
        assert!(!state.trackers[0].started);
    }
}

#[test]
fn failed_started_is_carried_by_the_next_request() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        for error in failures() {
            let mut state = scheduler(policy);
            assert_eq!(state.peek_event(0), AnnounceEvent::Started);
            state.record_failure(0, &error);
            state.retire_private(0);
            state.trackers[0].retry_at = None;
            assert!(!state.trackers[0].started);
            assert_eq!(state.peek_event(0), AnnounceEvent::Started);
            assert_eq!(state.take_event(0), AnnounceEvent::Started);
            assert_eq!(state.take_event(0), AnnounceEvent::None);
        }
    }
}

#[test]
fn started_failure_with_bep31_retry_in_is_still_deferred() {
    let mut state = scheduler(TrackerPolicy::Public);
    assert_eq!(state.peek_event(0), AnnounceEvent::Started);
    state.record_failure(
        0,
        &bep31_failure(Some(TrackerRetry::After(Duration::from_secs(3600)))),
    );
    assert!(!state.is_ready(0));
    assert!(!state.candidates().contains(&0));
    state.trackers[0].retry_at = Some(Instant::now());
    assert!(state.candidates().contains(&0));
    assert_eq!(state.peek_event(0), AnnounceEvent::Started);
}

#[test]
fn failed_paused_start_becomes_started_once_partial_seed_ends() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        state.partial_seed = true;
        assert_eq!(state.peek_event(0), AnnounceEvent::Paused);
        state.record_failure(0, &anyhow::anyhow!("HTTP 500"));
        assert_eq!(state.peek_event(0), AnnounceEvent::Paused);
        state.partial_seed = false;
        assert_eq!(state.peek_event(0), AnnounceEvent::Started);
        assert_eq!(state.take_event(0), AnnounceEvent::Started);
        assert_eq!(state.take_event(0), AnnounceEvent::None);
    }
}

#[test]
fn acknowledged_paused_counts_as_started() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.partial_seed = true;
    assert_eq!(state.take_event(0), AnnounceEvent::Paused);
    state.partial_seed = false;
    assert_eq!(state.peek_event(0), AnnounceEvent::None);
    assert_eq!(state.take_stopped(), vec![tracker_urls()[0].clone()]);
}

#[test]
fn failed_completed_stays_pending_and_is_retried_until_acknowledged() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        for error in failures() {
            let mut state = scheduler(policy);
            state.observe(&live_stats(50, 100));
            assert_eq!(state.take_event(0), AnnounceEvent::Started);
            state.record_success(0);
            state.observe(&live_stats(100, 100));
            assert_eq!(state.next_completion(), Some(0));
            assert_eq!(state.peek_event(0), AnnounceEvent::Completed);

            // The completion request fails: nothing may be marked as sent.
            state.record_failure(0, &error);
            state.defer_completion(0);
            assert!(state.trackers[0].completion_pending);
            assert!(!state.trackers[0].completed);
            assert!(!state.private_completion_sent);
            // Backoff applies to dedicated completion requests...
            assert_eq!(state.next_completion(), None);
            // ...but any announce that reaches the tracker still carries it.
            assert_eq!(state.peek_event(0), AnnounceEvent::Completed);

            state.trackers[0].retry_at = None;
            state.trackers[0].completion_retry_at = Some(Instant::now());
            assert_eq!(state.next_completion(), Some(0));
            assert_eq!(state.take_event(0), AnnounceEvent::Completed);

            // Exactly once: never again, not even at shutdown.
            assert_eq!(state.next_completion(), None);
            assert_eq!(state.peek_event(0), AnnounceEvent::None);
            assert_eq!(
                state.take_shutdown_events(),
                vec![(tracker_urls()[0].clone(), vec![AnnounceEvent::Stopped])]
            );
        }
    }
}

#[test]
fn failed_completed_is_retried_by_a_regular_cycle_announce() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe(&live_stats(50, 100));
    state.take_event(0);
    state.record_success(0);
    state.observe(&live_stats(100, 100));
    assert_eq!(state.peek_event(0), AnnounceEvent::Completed);
    state.record_failure(0, &anyhow::anyhow!("HTTP 500"));
    state.defer_completion(0);
    // A later cycle announce to the same tracker carries `completed`; its
    // success commits it and the dedicated retry disappears.
    assert_eq!(state.take_event(0), AnnounceEvent::Completed);
    state.trackers[0].completion_retry_at = None;
    assert_eq!(state.next_completion(), None);
    assert_eq!(state.take_event(0), AnnounceEvent::None);
}

#[test]
fn completed_retry_respects_bep31_retry_in_and_never() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        state.observe(&live_stats(50, 100));
        state.take_event(0);
        state.record_success(0);
        state.observe(&live_stats(100, 100));
        state.record_failure(
            0,
            &bep31_failure(Some(TrackerRetry::After(Duration::from_secs(3600)))),
        );
        state.defer_completion(0);
        state.trackers[0].completion_retry_at = None;
        assert_eq!(state.next_completion(), None);
        assert!(state.trackers[0].completion_pending);
        state.trackers[0].retry_at = Some(Instant::now());
        assert_eq!(state.next_completion(), Some(0));
        state.record_failure(0, &bep31_failure(Some(TrackerRetry::Never)));
        assert_eq!(state.next_completion(), None);
        assert!(state.trackers[0].completion_pending);
        assert!(!state.trackers[0].completed);
    }
}

#[test]
fn public_completion_failure_on_one_tracker_does_not_block_others() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe(&live_stats(50, 100));
    state.take_event(0);
    state.take_event(1);
    state.observe(&live_stats(100, 100));
    assert_eq!(state.next_completion(), Some(0));
    state.record_failure(0, &anyhow::anyhow!("HTTP 500"));
    state.defer_completion(0);
    assert_eq!(state.next_completion(), Some(1));
    assert_eq!(state.take_event(1), AnnounceEvent::Completed);
    assert_eq!(state.next_completion(), None);
    assert!(state.trackers[0].completion_pending);
}

#[test]
fn private_completion_failure_then_switch_delivers_once_to_new_active() {
    let mut state = scheduler(TrackerPolicy::Private);
    state.observe(&live_stats(50, 100));
    assert_eq!(state.take_event(0), AnnounceEvent::Started);
    state.record_success(0);
    state.observe(&live_stats(100, 100));
    assert_eq!(state.next_completion(), Some(0));
    assert_eq!(state.peek_event(0), AnnounceEvent::Completed);

    // Completion to the active tracker fails: run() retires it.
    state.record_failure(0, &anyhow::anyhow!("HTTP 500"));
    state.defer_completion(0);
    assert!(state.retire_private(0));
    assert!(!state.private_completion_sent);
    assert_eq!(state.next_completion(), None);
    state.commit_stopped(0);

    // The fallback tracker starts and becomes active: it now owes the one
    // private completion.
    assert_eq!(state.take_event(1), AnnounceEvent::Started);
    state.record_success(1);
    assert_eq!(state.next_completion(), Some(1));
    assert_eq!(state.take_event(1), AnnounceEvent::Completed);
    assert!(state.private_completion_sent);
    assert_eq!(state.next_completion(), None);
    assert_eq!(state.take_event(1), AnnounceEvent::None);

    // Switching back to the first tracker never repeats the completion.
    assert!(state.retire_private(1));
    state.commit_stopped(1);
    assert_eq!(state.take_event(0), AnnounceEvent::Started);
    state.record_success(0);
    assert_eq!(state.next_completion(), None);
    assert!(!state.trackers[0].completed);
    assert_eq!(state.take_event(0), AnnounceEvent::None);
    assert_eq!(
        state.take_shutdown_events(),
        vec![(tracker_urls()[0].clone(), vec![AnnounceEvent::Stopped])]
    );
}

#[test]
fn private_completion_failure_with_failed_retirement_is_redelivered_once() {
    let mut state = scheduler(TrackerPolicy::Private);
    state.observe(&live_stats(50, 100));
    state.take_event(0);
    state.record_success(0);
    state.observe(&live_stats(100, 100));
    state.record_failure(0, &anyhow::anyhow!("HTTP 500"));
    assert!(state.retire_private(0));
    // The retirement `stopped` failed too: not committed, tracker is not stopped.
    assert!(!state.trackers[0].stopped);
    assert_eq!(state.peek_event(0), AnnounceEvent::None);
    state.record_success(0);
    assert_eq!(state.next_completion(), Some(0));
    assert_eq!(state.take_event(0), AnnounceEvent::Completed);
    assert_eq!(state.next_completion(), None);
    assert_eq!(state.take_event(0), AnnounceEvent::None);
}

#[test]
fn unacknowledged_retirement_is_retried_by_the_final_stop() {
    let mut state = scheduler(TrackerPolicy::Private);
    state.take_event(0);
    state.record_success(0);
    assert!(state.retire_private(0));
    // Retirement request failed: no commit, so shutdown still stops it once.
    assert_eq!(state.take_stopped(), vec![tracker_urls()[0].clone()]);
    assert!(state.take_stopped().is_empty());
}

#[test]
fn first_announce_in_flight_when_download_completes_still_owes_completed() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe(&live_stats(50, 100));
    state.take_event(0);
    state.record_success(0);
    // Tracker 1's `started` is built while the download is incomplete...
    let event = state.peek_event(1);
    let observed_at_send = state.observed_completion;
    assert_eq!(event, AnnounceEvent::Started);
    // ...and the download completes before the response arrives.
    state.observe(&live_stats(100, 100));
    assert!(!state.trackers[1].completion_pending);
    state.commit_event(1, event, observed_at_send);
    assert!(state.trackers[1].completion_pending);
    assert_eq!(state.take_event(1), AnnounceEvent::Completed);
    assert_eq!(state.next_completion(), Some(0));
}

#[test]
fn first_announce_sent_after_completion_does_not_owe_completed() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe(&live_stats(50, 100));
    state.take_event(0);
    state.observe(&live_stats(100, 100));
    let event = state.peek_event(1);
    state.commit_event(1, event, state.observed_completion);
    assert!(!state.trackers[1].completion_pending);
}

#[test]
fn completion_before_participation_survives_failed_first_started() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe_download(&live_stats(100, 100), true);
    assert!(state.completion_before_participation);
    assert_eq!(state.peek_event(0), AnnounceEvent::Started);
    state.record_failure(0, &anyhow::anyhow!("HTTP 500"));
    assert!(state.completion_before_participation);
    assert_eq!(state.next_completion(), None);
    assert_eq!(state.take_event(0), AnnounceEvent::Started);
    assert!(!state.completion_before_participation);
    assert_eq!(state.next_completion(), Some(0));
    assert_eq!(state.take_event(0), AnnounceEvent::Completed);
}

#[test]
fn shutdown_sends_pending_completed_then_stopped_once() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        state.observe(&live_stats(50, 100));
        state.take_event(0);
        state.record_success(0);
        state.observe(&live_stats(100, 100));
        // A failed completion (still inside its dedicated backoff) is retried
        // at shutdown regardless of that backoff.
        state.record_failure(0, &anyhow::anyhow!("HTTP 500"));
        state.defer_completion(0);
        assert_eq!(state.next_completion(), None);
        let events = state.take_shutdown_events();
        assert_eq!(
            events,
            vec![(
                tracker_urls()[0].clone(),
                vec![AnnounceEvent::Completed, AnnounceEvent::Stopped],
            )]
        );
        // No double send: the shutdown path consumed it.
        assert!(state.take_shutdown_events().is_empty());
        assert!(!state.trackers[0].completion_pending);
    }
}

#[test]
fn shutdown_does_not_resend_acknowledged_completed() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe(&live_stats(50, 100));
    state.take_event(0);
    state.observe(&live_stats(100, 100));
    assert_eq!(state.take_event(0), AnnounceEvent::Completed);
    assert_eq!(
        state.take_shutdown_events(),
        vec![(tracker_urls()[0].clone(), vec![AnnounceEvent::Stopped])]
    );
}

#[test]
fn shutdown_never_sends_stopped_to_unacknowledged_trackers() {
    for policy in [TrackerPolicy::Public, TrackerPolicy::Private] {
        let mut state = scheduler(policy);
        assert_eq!(state.peek_event(0), AnnounceEvent::Started);
        state.record_failure(0, &anyhow::anyhow!("HTTP 500"));
        assert_eq!(state.take_event(1), AnnounceEvent::Started);
        state.record_success(1);
        assert_eq!(
            state.take_shutdown_events(),
            vec![(tracker_urls()[1].clone(), vec![AnnounceEvent::Stopped])]
        );
        assert!(state.take_shutdown_events().is_empty());
    }
}

#[test]
fn shutdown_skips_completion_for_failed_start_even_if_download_finished() {
    let mut state = scheduler(TrackerPolicy::Public);
    state.observe(&live_stats(50, 100));
    assert_eq!(state.peek_event(0), AnnounceEvent::Started);
    state.record_failure(0, &anyhow::anyhow!("HTTP 500"));
    state.observe_download(&live_stats(100, 100), true);
    assert!(state.take_shutdown_events().is_empty());
}

/// Reads one HTTP request header and returns the request line.
async fn read_request_line(stream: &mut tokio::net::TcpStream) -> Option<String> {
    use tokio::io::AsyncReadExt;
    let mut header = Vec::new();
    let mut chunk = [0u8; 1024];
    while !header.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
        let received = stream.read(&mut chunk).await.ok()?;
        if received == 0 {
            return None;
        }
        header.extend_from_slice(&chunk[..received]);
    }
    let text = String::from_utf8_lossy(&header);
    return text.lines().next().map(str::to_owned);
}

async fn respond(stream: &mut tokio::net::TcpStream) {
    use tokio::io::AsyncWriteExt;
    let body = b"d8:intervali1e5:peers0:e";
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    let _ = stream.write_all(&response).await;
    let _ = stream.shutdown().await;
}

#[tokio::test]
async fn stop_waits_for_in_flight_regular_announce_instead_of_aborting_it() {
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!(
        "http://{}/announce",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let (held_tx, held_rx) = tokio::sync::oneshot::channel::<()>();
    let (outcome_tx, mut outcome_rx) = mpsc::unbounded_channel::<(String, bool)>();
    let server = tokio::spawn(async move {
        let mut held_tx = Some(held_tx);
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let Some(line) = read_request_line(&mut stream).await else {
                outcome_tx
                    .send(("aborted before request".to_owned(), true))
                    .unwrap();
                continue;
            };
            let event = if line.contains("event=started") {
                "started"
            } else if line.contains("event=stopped") {
                "stopped"
            } else if line.contains("event=") {
                "other"
            } else {
                "none"
            };
            if event == "none"
                && let Some(held) = held_tx.take()
            {
                // Hold the regular announce while the client is asked to stop.
                held.send(()).unwrap();
                let mut probe = [0u8; 1];
                let aborted = tokio::select! {
                    read = stream.read(&mut probe) => matches!(read, Ok(0) | Err(_)),
                    _ = tokio::time::sleep(Duration::from_millis(300)) => false,
                };
                if !aborted {
                    respond(&mut stream).await;
                }
                outcome_tx.send((event.to_owned(), aborted)).unwrap();
                continue;
            }
            respond(&mut stream).await;
            outcome_tx.send((event.to_owned(), false)).unwrap();
        }
    });

    let stop = CancellationToken::new();
    let udp = UdpTrackerClient::new(stop.clone(), None).await.unwrap();
    let client = TrackerClient::new(reqwest::Client::builder().no_proxy().build().unwrap(), udp);
    let (_messages, control) = TrackerComms::start_managed_with_client(
        Id20::new([1; 20]),
        Id20::new([2; 20]),
        TrackerSet::new(vec![vec![url]], TrackerPolicy::Public),
        Box::new(FixedStats(live_stats(0, 100))),
        Some(Duration::from_millis(10)),
        6881,
        client,
    )
    .unwrap();

    tokio::time::timeout(Duration::from_secs(5), held_rx)
        .await
        .expect("regular announce never arrived")
        .unwrap();
    assert!(control.stop().await, "tracker task did not finish in time");

    let mut seen = Vec::new();
    while let Ok(Some(outcome)) =
        tokio::time::timeout(Duration::from_millis(500), outcome_rx.recv()).await
    {
        seen.push(outcome);
    }
    server.abort();
    stop.cancel();
    assert!(
        seen.iter().all(|(_, aborted)| !aborted),
        "a tracker connection was aborted: {seen:?}"
    );
    assert_eq!(
        seen.iter()
            .map(|(event, _)| event.as_str())
            .collect::<Vec<_>>(),
        ["started", "none", "stopped"],
    );
}
