use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::process::{Child, Command};

use crate::time::timeout;

pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub struct ChildProcess {
    child: Child,
    shutdown_timeout: Duration,
}

impl ChildProcess {
    pub fn spawn(command: Command) -> Result<Self> {
        return Self::spawn_with_shutdown_timeout(command, DEFAULT_SHUTDOWN_TIMEOUT);
    }

    pub fn spawn_with_shutdown_timeout(
        mut command: Command,
        shutdown_timeout: Duration,
    ) -> Result<Self> {
        ensure!(
            !shutdown_timeout.is_zero(),
            "child shutdown timeout must be greater than zero"
        );
        command
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let child = command.spawn().context("spawn guarded child process")?;
        return Ok(Self {
            child,
            shutdown_timeout,
        });
    }

    pub fn id(&self) -> Option<u32> {
        return self.child.id();
    }

    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
        return self.child.try_wait().context("poll guarded child process");
    }

    pub async fn wait(&mut self, limit: Duration) -> Result<ExitStatus> {
        let result = timeout("wait for child process", limit, self.child.wait())
            .await
            .and_then(|status| return status.context("wait for guarded child process"));
        match result {
            Ok(status) => return Ok(status),
            Err(error) => {
                if let Err(cleanup) = self.shutdown().await {
                    return Err(error.context(format!("child cleanup also failed: {cleanup:#}")));
                }
                return Err(error);
            }
        }
    }

    pub async fn shutdown(&mut self) -> Result<ExitStatus> {
        if let Some(status) = self.try_wait()? {
            return Ok(status);
        }
        self.child
            .start_kill()
            .context("kill guarded child process")?;
        return timeout(
            "reap child process after kill",
            self.shutdown_timeout,
            self.child.wait(),
        )
        .await?
        .context("reap guarded child process");
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use anyhow::Result;
    use tokio::process::Command;

    use super::ChildProcess;

    #[tokio::test]
    async fn spawn_failure_is_reported() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let command = Command::new(temporary.path().join("missing-executable"));
        let error = ChildProcess::spawn(command).unwrap_err();
        assert!(error.to_string().contains("spawn guarded child process"));
        return Ok(());
    }

    #[tokio::test]
    async fn zero_shutdown_timeout_is_rejected_before_spawn() {
        let error = ChildProcess::spawn_with_shutdown_timeout(
            Command::new("must-not-be-spawned"),
            Duration::ZERO,
        )
        .unwrap_err();
        assert!(error.to_string().contains("greater than zero"));
    }

    #[cfg(unix)]
    mod unix {
        use std::process::Stdio;
        use std::time::Duration;

        use anyhow::{Result, bail};
        use tokio::process::Command;

        use super::ChildProcess;
        use crate::time::timeout;

        fn sleeping_child() -> Command {
            let mut command = Command::new("sleep");
            command.arg("60");
            return command;
        }

        async fn assert_stopped(process_id: u32) -> Result<()> {
            return timeout(
                "confirm child was killed and reaped",
                Duration::from_secs(5),
                async {
                    loop {
                        let status = Command::new("kill")
                            .arg("-0")
                            .arg(process_id.to_string())
                            .kill_on_drop(true)
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status()
                            .await?;
                        if !status.success() {
                            return Ok(());
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                },
            )
            .await?;
        }

        #[tokio::test]
        async fn explicit_shutdown_kills_and_reaps() -> Result<()> {
            let mut child = ChildProcess::spawn(sleeping_child())?;
            let process_id = child.id().expect("running child has a process ID");
            assert!(child.try_wait()?.is_none());
            let status = child.shutdown().await?;
            assert!(!status.success());
            assert!(child.id().is_none());
            assert_eq!(child.try_wait()?, Some(status));
            assert_eq!(child.shutdown().await?, status);
            assert_stopped(process_id).await?;
            return Ok(());
        }

        #[tokio::test]
        async fn wait_reports_success_and_failure_exit_statuses() -> Result<()> {
            for exit_code in [0, 7] {
                let mut command = Command::new("sh");
                command.arg("-c").arg(format!("exit {exit_code}"));
                let mut child = ChildProcess::spawn(command)?;
                let status = child.wait(Duration::from_secs(5)).await?;
                assert_eq!(status.code(), Some(exit_code));
                assert_eq!(child.shutdown().await?, status);
            }
            return Ok(());
        }

        #[tokio::test]
        async fn timed_out_wait_cleans_up_before_returning() -> Result<()> {
            let mut child = ChildProcess::spawn(sleeping_child())?;
            let process_id = child.id().expect("running child has a process ID");
            let error = child.wait(Duration::from_millis(10)).await.unwrap_err();
            assert!(error.to_string().contains("wait for child process"));
            assert!(error.to_string().contains("timed out"));
            assert!(child.id().is_none());
            assert_stopped(process_id).await?;
            return Ok(());
        }

        #[tokio::test]
        async fn dropping_guard_kills_child() -> Result<()> {
            let child = ChildProcess::spawn(sleeping_child())?;
            let process_id = child.id().expect("running child has a process ID");
            drop(child);
            assert_stopped(process_id).await?;
            return Ok(());
        }

        fn failing_operation(process_id: &mut Option<u32>) -> Result<()> {
            let child = ChildProcess::spawn(sleeping_child())?;
            *process_id = child.id();
            bail!("deliberate operation failure");
        }

        #[tokio::test]
        async fn operation_failure_drops_and_cleans_up_child() -> Result<()> {
            let mut process_id = None;
            let error = failing_operation(&mut process_id).unwrap_err();
            assert!(error.to_string().contains("deliberate operation failure"));
            assert_stopped(process_id.expect("operation spawned a child")).await?;
            return Ok(());
        }
    }
}
