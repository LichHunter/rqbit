//! `Session::stop` and the work that must not be cut short.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::{Session, SessionOptions};

async fn bare_session() -> Arc<Session> {
    return Session::new_with_opts(
        std::env::temp_dir().join("does_not_exist"),
        SessionOptions {
            dht: None,
            persistence: None,
            listen: None,
            disable_local_service_discovery: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
}

/// A task spawned as must-finish is not dropped by the session's cancellation, and `stop` does
/// not return before it is done. The test holds it on a gate, so no timing is involved.
#[tokio::test]
async fn stop_waits_for_must_finish_work() {
    let session = bare_session().await;
    let (release, gate) = tokio::sync::oneshot::channel::<()>();
    let finished = Arc::new(AtomicBool::new(false));
    session.spawn_must_finish(tracing::Span::none(), "gated", {
        let finished = finished.clone();
        async move {
            gate.await?;
            finished.store(true, Ordering::SeqCst);
            return Ok(());
        }
    });

    let mut stop = Box::pin(session.stop());
    // The token is cancelled by now, and the gated task still has not finished: `stop` waits.
    assert!(futures::poll!(stop.as_mut()).is_pending());
    assert!(!finished.load(Ordering::SeqCst));

    release.send(()).unwrap();
    stop.await;
    assert!(finished.load(Ordering::SeqCst));
}

/// Work that the session's cancellation drops (the ordinary `spawn`) does not hold `stop` up.
#[tokio::test]
async fn stop_does_not_wait_for_cancellable_work() {
    let session = bare_session().await;
    session.spawn(
        tracing::Span::none(),
        "never finishes",
        std::future::pending::<anyhow::Result<()>>(),
    );
    session.stop().await;
}
