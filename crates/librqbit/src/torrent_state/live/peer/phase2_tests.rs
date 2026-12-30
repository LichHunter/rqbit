use super::*;
use futures::FutureExt;
use librqbit_core::lengths::{Lengths, UploadRange};
use tokio_util::sync::CancellationToken;

fn live_peer(fast: bool) -> (LivePeerState, PeerRx) {
    let (sender, receiver) = unbounded_channel();
    let mut live = LivePeerState::new(
        Id20::new([21; 20]),
        sender,
        false,
        ConnectionKind::Tcp,
        false,
    );
    live.fast = fast;
    return (live, receiver);
}

fn chunks() -> Vec<ChunkInfo> {
    let lengths = Lengths::new(3 * 32768, 32768).unwrap();
    let mut chunks = Vec::new();
    for piece in lengths.iter_piece_infos() {
        chunks.extend(lengths.iter_chunk_infos(piece.piece_index));
    }
    assert_eq!(chunks.len(), 6);
    return chunks;
}

fn request(chunk: ChunkInfo) -> Request {
    return Request {
        index: chunk.piece_index.get(),
        begin: chunk.offset,
        length: chunk.size,
    };
}

fn request_key(request: Request) -> (u32, u32, u32) {
    return (request.index, request.begin, request.length);
}

fn assert_rejects(rejected: &[Request], expected: Request, count: usize) {
    assert_eq!(rejected.len(), count);
    assert!(rejected.iter().all(|rejected| {
        return request_key(*rejected) == request_key(expected);
    }));
    return;
}

fn assert_silent(receiver: &mut PeerRx) {
    assert!(matches!(
        receiver.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    return;
}

fn cancellations(receiver: &mut PeerRx) -> HashSet<(u32, u32, u32)> {
    let mut requests = HashSet::new();
    while let Ok(message) = receiver.try_recv() {
        match message {
            WriterRequest::Message(Message::Cancel(request)) => {
                assert!(requests.insert(request_key(request)), "duplicate cancel");
            }
            _ => panic!("unexpected writer message instead of cancel"),
        }
    }
    return requests;
}

#[test]
fn fast_reject_requires_exact_inflight_request_and_notifies_only_on_removal() {
    let chunks = chunks();
    let (mut live, mut receiver) = live_peer(true);
    assert!(live.add_inflight_request(chunks[0]));
    assert!(live.add_inflight_request(chunks[2]));
    let notification = live.request_slots_changed();
    let notified = notification.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    for wrong in [
        chunks[4],
        ChunkInfo {
            offset: chunks[0].offset + 1,
            ..chunks[0]
        },
        ChunkInfo {
            size: chunks[0].size - 1,
            ..chunks[0]
        },
    ] {
        assert!(!live.reject_request(&wrong));
        assert_eq!(live.requested_inflight_count(), 2);
        assert!(notified.as_mut().now_or_never().is_none());
    }
    assert!(live.reject_request(&chunks[0]));
    assert!(notified.as_mut().now_or_never().is_some());
    assert_eq!(live.requested_inflight_count(), 1);
    assert_eq!(live.inflight_requests, HashSet::from([chunks[2]]));
    assert!(!live.reject_request(&chunks[0]));
    assert!(matches!(
        live.remove_inflight_request(&chunks[0]),
        RemoveInflightRequestResult::Unexpected
    ));
    assert_silent(&mut receiver);
    return;
}

#[test]
fn fast_cancelled_chunks_require_exact_matches_instead_of_generic_late_tolerance() {
    let chunks = chunks();
    let (mut live, mut receiver) = live_peer(true);
    live.late_cancelled_request_tolerance = 8;
    for chunk in &chunks[..3] {
        assert!(live.add_inflight_request(*chunk));
    }
    live.cancel_inflight_requests_for_piece(chunks[0].piece_index);
    assert_eq!(live.requested_inflight_count(), 3);
    assert_eq!(live.inflight_requests, HashSet::from([chunks[2]]));
    assert_eq!(
        live.cancelled_fast_requests,
        HashSet::from([chunks[0], chunks[1]])
    );
    assert_eq!(
        cancellations(&mut receiver),
        HashSet::from([
            request_key(request(chunks[0])),
            request_key(request(chunks[1]))
        ])
    );
    for wrong in [
        chunks[4],
        ChunkInfo {
            offset: chunks[0].offset + 1,
            ..chunks[0]
        },
        ChunkInfo {
            size: chunks[0].size - 1,
            ..chunks[0]
        },
    ] {
        assert!(matches!(
            live.remove_inflight_request(&wrong),
            RemoveInflightRequestResult::Unexpected
        ));
        assert!(!live.reject_request(&wrong));
        assert_eq!(live.requested_inflight_count(), 3);
    }
    assert!(matches!(
        live.remove_inflight_request(&chunks[0]),
        RemoveInflightRequestResult::LateCanceled
    ));
    assert_eq!(live.requested_inflight_count(), 2);
    assert!(matches!(
        live.remove_inflight_request(&chunks[0]),
        RemoveInflightRequestResult::Unexpected
    ));
    assert!(matches!(
        live.remove_inflight_request(&chunks[1]),
        RemoveInflightRequestResult::LateCanceled
    ));
    assert!(matches!(
        live.remove_inflight_request(&chunks[2]),
        RemoveInflightRequestResult::Expected
    ));
    assert_eq!(live.requested_inflight_count(), 0);
    assert_eq!(live.late_cancelled_request_tolerance, 8);
    assert_silent(&mut receiver);
    return;
}

#[test]
fn fast_cancelled_request_blocks_duplicates_until_exact_reject_then_allows_rerequest() {
    let chunk = chunks()[0];
    let (mut live, mut receiver) = live_peer(true);
    assert!(live.add_inflight_request(chunk));
    assert!(!live.add_inflight_request(chunk));
    live.cancel_inflight_requests_for_piece(chunk.piece_index);
    live.cancel_inflight_requests_for_piece(chunk.piece_index);
    assert_eq!(live.requested_inflight_count(), 1);
    assert!(!live.add_inflight_request(chunk));
    assert_eq!(
        cancellations(&mut receiver),
        HashSet::from([request_key(request(chunk))])
    );
    let notification = live.request_slots_changed();
    let notified = notification.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    assert!(live.reject_request(&chunk));
    assert!(notified.as_mut().now_or_never().is_some());
    assert!(!live.reject_request(&chunk));
    assert_eq!(live.requested_inflight_count(), 0);
    assert!(live.cancelled_fast_requests.is_empty());
    assert!(live.add_inflight_request(chunk));
    assert!(!live.add_inflight_request(chunk));
    assert!(matches!(
        live.remove_inflight_request(&chunk),
        RemoveInflightRequestResult::Expected
    ));
    assert_eq!(live.requested_inflight_count(), 0);
    assert_silent(&mut receiver);
    return;
}

#[test]
fn fast_cancellations_reserve_request_window_slots_until_rejected() {
    let chunks = chunks();
    let window = 3;
    let (mut live, mut receiver) = live_peer(true);
    for chunk in &chunks[..window] {
        assert!(live.add_inflight_request(*chunk));
    }
    live.cancel_inflight_requests_for_piece(chunks[0].piece_index);
    live.cancel_inflight_requests_for_piece(chunks[2].piece_index);
    assert!(live.inflight_requests.is_empty());
    assert_eq!(live.cancelled_fast_requests.len(), window);
    for chunk in &chunks[..window] {
        live.cancel_inflight_requests_for_piece(chunk.piece_index);
        assert!(!live.add_inflight_request(*chunk));
        assert_eq!(live.requested_inflight_count(), window);
    }
    assert_eq!(cancellations(&mut receiver).len(), window);
    assert!(live.reject_request(&chunks[0]));
    assert_eq!(live.requested_inflight_count(), window - 1);
    assert!(live.add_inflight_request(chunks[4]));
    assert_eq!(live.requested_inflight_count(), window);
    live.cancel_inflight_requests_for_piece(chunks[4].piece_index);
    assert_eq!(live.requested_inflight_count(), window);
    assert_eq!(cancellations(&mut receiver).len(), 1);
    for (remaining, chunk) in [chunks[1], chunks[2], chunks[4]].iter().enumerate() {
        assert!(live.reject_request(chunk));
        assert_eq!(live.requested_inflight_count(), window - remaining - 1);
    }
    assert!(live.cancelled_fast_requests.is_empty());
    assert!(live.add_inflight_request(chunks[0]));
    assert_eq!(live.requested_inflight_count(), 1);
    assert_silent(&mut receiver);
    return;
}

#[test]
fn legacy_piece_withdrawal_is_silent_and_preserves_other_piece_requests() {
    let chunks = chunks();
    let (mut live, mut receiver) = live_peer(false);
    for chunk in &chunks[..3] {
        assert!(live.add_inflight_request(*chunk));
    }
    let notification = live.request_slots_changed();
    let notified = notification.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    let forgotten = live.forget_requests(Some(chunks[0].piece_index));
    assert_eq!(
        forgotten.into_iter().collect::<HashSet<_>>(),
        HashSet::from([chunks[0], chunks[1]])
    );
    assert!(notified.as_mut().now_or_never().is_some());
    assert_eq!(live.inflight_requests, HashSet::from([chunks[2]]));
    assert_eq!(live.requested_inflight_count(), 1);
    assert_eq!(live.late_cancelled_request_tolerance, 2);
    assert!(live.cancelled_fast_requests.is_empty());
    assert!(live.forget_requests(Some(chunks[0].piece_index)).is_empty());
    assert_eq!(live.late_cancelled_request_tolerance, 2);
    assert_silent(&mut receiver);
    assert!(matches!(
        live.remove_inflight_request(&chunks[2]),
        RemoveInflightRequestResult::Expected
    ));
    assert_eq!(live.late_cancelled_request_tolerance, 2);
    for chunk in [chunks[0], chunks[5]] {
        assert!(matches!(
            live.remove_inflight_request(&chunk),
            RemoveInflightRequestResult::LateCanceled
        ));
    }
    assert!(matches!(
        live.remove_inflight_request(&chunks[1]),
        RemoveInflightRequestResult::Unexpected
    ));
    assert_eq!(live.late_cancelled_request_tolerance, 0);
    return;
}

#[test]
fn legacy_whole_choke_discards_all_requests_silently_with_bounded_late_tolerance() {
    let chunks = chunks();
    let (mut live, mut receiver) = live_peer(false);
    for chunk in &chunks {
        assert!(live.add_inflight_request(*chunk));
    }
    let forgotten = live.forget_requests(None);
    assert_eq!(
        forgotten.into_iter().collect::<HashSet<_>>(),
        chunks.iter().copied().collect::<HashSet<_>>()
    );
    assert_eq!(live.requested_inflight_count(), 0);
    assert!(live.inflight_requests.is_empty());
    assert!(live.cancelled_fast_requests.is_empty());
    assert_eq!(
        live.late_cancelled_request_tolerance,
        u32::try_from(chunks.len()).unwrap()
    );
    assert!(live.forget_requests(None).is_empty());
    assert_silent(&mut receiver);
    assert!(live.add_inflight_request(chunks[0]));
    assert!(matches!(
        live.remove_inflight_request(&chunks[0]),
        RemoveInflightRequestResult::Expected
    ));
    assert_eq!(
        live.late_cancelled_request_tolerance,
        u32::try_from(chunks.len()).unwrap()
    );
    for chunk in &chunks {
        assert!(matches!(
            live.remove_inflight_request(chunk),
            RemoveInflightRequestResult::LateCanceled
        ));
    }
    assert_eq!(live.late_cancelled_request_tolerance, 0);
    assert!(matches!(
        live.remove_inflight_request(&chunks[0]),
        RemoveInflightRequestResult::Unexpected
    ));
    return;
}

#[test]
fn fast_upload_cancel_mismatches_do_not_claim_or_cancel_any_generation() {
    let chunks = chunks();
    let connection = CancellationToken::new();
    let mut pending = PendingUploads::default();
    let token = UploadRequestToken::new(&connection);
    pending.register(UploadRange::from(chunks[0]), token.clone());
    for wrong in [
        request(chunks[2]),
        Request {
            begin: chunks[0].offset + 1,
            ..request(chunks[0])
        },
        Request {
            length: chunks[0].size - 1,
            ..request(chunks[0])
        },
    ] {
        assert!(pending.cancel_fast(wrong).is_empty());
        assert!(!token.is_finished());
        assert!(!token.is_cancelled());
        assert_eq!(pending.requests[&UploadRange::from(chunks[0])].len(), 1);
    }
    assert_rejects(
        &pending.cancel_fast(request(chunks[0])),
        request(chunks[0]),
        1,
    );
    assert!(token.is_cancelled());
    return;
}

#[test]
fn fast_upload_cancel_claims_once_and_prevents_writer_from_sending_piece() {
    let chunk = chunks()[0];
    let connection = CancellationToken::new();
    let mut pending = PendingUploads::default();
    let token = UploadRequestToken::new(&connection);
    let writer_token = token.clone();
    pending.register(UploadRange::from(chunk), token.clone());
    assert_rejects(&pending.cancel_fast(request(chunk)), request(chunk), 1);
    assert!(token.is_finished());
    assert!(token.is_cancelled());
    assert!(writer_token.is_cancelled());
    assert!(!writer_token.try_finish());
    assert!(pending.cancel_fast(request(chunk)).is_empty());
    assert!(pending.requests.is_empty());
    assert!(!connection.is_cancelled());
    return;
}

#[test]
fn writer_first_claim_leaves_piece_uncancelled_and_produces_no_reject() {
    let chunk = chunks()[0];
    let connection = CancellationToken::new();
    let mut pending = PendingUploads::default();
    let token = UploadRequestToken::new(&connection);
    let writer_token = token.clone();
    pending.register(UploadRange::from(chunk), token.clone());
    assert!(writer_token.try_finish());
    assert!(pending.cancel_fast(request(chunk)).is_empty());
    assert!(pending.cancel_fast(request(chunk)).is_empty());
    assert!(pending.requests.is_empty());
    assert!(token.is_finished());
    assert!(!token.is_cancelled());
    assert!(!writer_token.is_cancelled());
    assert!(writer_token.cancelled().now_or_never().is_none());
    assert!(!token.try_finish());
    assert!(!connection.is_cancelled());
    return;
}

#[test]
fn identical_upload_requests_have_separate_claims_and_rerequest_generation() {
    let chunk = chunks()[0];
    let connection = CancellationToken::new();
    let mut pending = PendingUploads::default();
    let first = UploadRequestToken::new(&connection);
    let duplicate = UploadRequestToken::new(&connection);
    pending.register(UploadRange::from(chunk), first.clone());
    pending.register(UploadRange::from(chunk), duplicate.clone());
    assert_eq!(pending.requests[&UploadRange::from(chunk)].len(), 2);
    assert_rejects(&pending.cancel_fast(request(chunk)), request(chunk), 2);
    assert!(first.is_cancelled());
    assert!(duplicate.is_cancelled());
    assert!(!first.try_finish());
    assert!(!duplicate.try_finish());
    assert!(pending.cancel_fast(request(chunk)).is_empty());
    let replacement = UploadRequestToken::new(&connection);
    pending.register(UploadRange::from(chunk), replacement.clone());
    assert_eq!(pending.requests[&UploadRange::from(chunk)].len(), 1);
    assert!(!replacement.is_finished());
    assert!(!replacement.is_cancelled());
    assert!(replacement.try_finish());
    assert!(pending.cancel_fast(request(chunk)).is_empty());
    assert!(!replacement.is_cancelled());
    return;
}

#[test]
fn duplicate_registration_of_one_upload_generation_still_yields_one_reject() {
    let chunk = chunks()[0];
    let connection = CancellationToken::new();
    let mut pending = PendingUploads::default();
    let token = UploadRequestToken::new(&connection);
    pending.register(UploadRange::from(chunk), token.clone());
    pending.register(UploadRange::from(chunk), token.clone());
    assert_rejects(&pending.cancel_fast(request(chunk)), request(chunk), 1);
    assert!(token.is_cancelled());
    assert!(!token.try_finish());
    assert!(pending.cancel_fast(request(chunk)).is_empty());
    return;
}

#[test]
fn identical_upload_generations_can_have_one_piece_winner_and_one_reject_winner() {
    let chunk = chunks()[0];
    let connection = CancellationToken::new();
    let mut pending = PendingUploads::default();
    let writer_first = UploadRequestToken::new(&connection);
    let cancel_first = UploadRequestToken::new(&connection);
    pending.register(UploadRange::from(chunk), writer_first.clone());
    pending.register(UploadRange::from(chunk), cancel_first.clone());
    assert!(writer_first.try_finish());
    assert_rejects(&pending.cancel_fast(request(chunk)), request(chunk), 1);
    assert!(!writer_first.is_cancelled());
    assert!(writer_first.cancelled().now_or_never().is_none());
    assert!(cancel_first.is_cancelled());
    assert!(!cancel_first.try_finish());
    assert!(pending.cancel_fast(request(chunk)).is_empty());
    assert!(pending.requests.is_empty());
    return;
}
