//! A service binary's exit on `SIGTERM` or `SIGINT`. Feature `cli`.
//!
//! Spec: none (infrastructure).
//!
//! Impl (service-nodes plan S7): as PID 1 in a container a process that installs no handler ignores `SIGTERM`, so
//! `docker stop` waited out its 10 s and killed it; under systemd the default action ended it at once. The mailbox
//! writes each change as it happens, so leaving at once loses nothing; the relay writes a moment later and finishes that
//! first ([`exit_on_terminate_after`]).

/// How long [`exit_on_terminate_after`] waits, seconds: less than the 10 a container is given.
pub const LAST_S: u64 = 5;

/// Exit the process (status 0) on the first `SIGTERM` or `SIGINT`, logging which.
#[cfg(unix)]
pub fn exit_on_terminate() -> std::io::Result<tokio::task::JoinHandle<()>> {
    exit_on_terminate_after(std::future::ready(()))
}

/// [`exit_on_terminate`], once `last` is done or [`LAST_S`] seconds have passed.
#[cfg(unix)]
pub fn exit_on_terminate_after(last: impl std::future::Future<Output = ()> + Send + 'static) -> std::io::Result<tokio::task::JoinHandle<()>> {
    use tokio::signal::unix::{signal, SignalKind};
    let (mut term, mut int) = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
    Ok(tokio::spawn(async move {
        let which = tokio::select! {
            _ = term.recv() => "SIGTERM",
            _ = int.recv() => "SIGINT",
        };
        tracing::info!("{which}: exiting");
        let _ = tokio::time::timeout(std::time::Duration::from_secs(LAST_S), last).await;
        std::process::exit(0);
    }))
}
