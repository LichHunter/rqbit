use std::future::Future;
use std::time::Duration;

use anyhow::{Result, anyhow};

pub async fn timeout<Operation>(
    operation: &str,
    limit: Duration,
    future: Operation,
) -> Result<Operation::Output>
where
    Operation: Future,
{
    return tokio::time::timeout(limit, future)
        .await
        .map_err(|_| anyhow!("operation {operation:?} timed out after {limit:?}"));
}

#[cfg(test)]
mod tests {
    use std::future::{pending, ready};
    use std::time::Duration;

    use anyhow::Result;

    use super::timeout;

    #[tokio::test]
    async fn completed_operation_returns_its_output() -> Result<()> {
        let value = timeout("read fixture", Duration::from_secs(1), ready(42)).await?;
        assert_eq!(value, 42);
        return Ok(());
    }

    #[tokio::test]
    async fn timeout_diagnostic_names_operation_and_limit() {
        let error = timeout(
            "wait for peer handshake",
            Duration::from_millis(10),
            pending::<()>(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "operation \"wait for peer handshake\" timed out after 10ms"
        );
    }

    #[tokio::test]
    async fn timeout_drops_the_incomplete_operation() {
        let (sender, receiver) = tokio::sync::oneshot::channel::<()>();
        let operation = async move {
            let _sender = sender;
            pending::<()>().await;
        };
        assert!(
            timeout("incomplete operation", Duration::from_millis(10), operation)
                .await
                .is_err()
        );
        assert!(receiver.await.is_err());
    }
}
