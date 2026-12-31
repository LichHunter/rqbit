#![allow(clippy::needless_return)]
#![cfg(target_os = "linux")]

//! A web seed must not hold a whole piece in memory.
//!
//! The piece length of a v1 torrent is whatever the `.torrent` says, up to 1 GiB. A web seed that
//! reserves a buffer of that size for the piece it gets takes the process down when the memory
//! is not there (a failed allocation aborts), and a `.torrent` is all it takes to ask for it.
//!
//! This is a test binary of its own with ONE test, because the limit on the address space is
//! the whole process's.
//!
//! The torrent here declares one piece of 1 GiB (the largest there may be) and a web seed whose
//! server has only a few bytes. The address space is limited to what it is when the torrent is
//! added plus [`HEADROOM`], which is less than the piece. A client that allocates the piece
//! aborts; one that streams it sends its request, which the server sees.

#[allow(dead_code)]
mod common;

use anyhow::{Context, Result, ensure};
use common::LocalSession;
use librqbit::{AddTorrent, AddTorrentOptions, ListenerMode};
use librqbit_protocol_test_support::web_seed::{WebSeedFile, WebSeedServer};
use tempfile::TempDir;

const PIECE_LENGTH: u64 = 1 << 30;

/// How much more address space than the process has when the torrent is added it may get.
///
/// The torrent is added with a limit of `current size + HEADROOM`. What the client needs for one
/// web seed beyond that is thread stacks (and the memory areas that the allocator sets aside for
/// each thread) and buffers: the test prints the growth of the peak, 130 MiB when measured. The
/// piece is 1024 MiB. 768 MiB is almost six times what the streaming client needs and 256 MiB
/// short of what a whole-piece buffer needs on top of that, so neither a bigger process nor a
/// slower machine can make this pass or fail by accident.
const HEADROOM: u64 = 768 << 20;

/// A number of the `/proc/self/status` file, in bytes (it gives kB).
fn status_bytes(field: &str) -> Result<u64> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let line = status
        .lines()
        .find(|line| line.starts_with(field))
        .with_context(|| format!("no {field} in /proc/self/status"))?;
    let kib: u64 = line
        .split_whitespace()
        .nth(1)
        .context("no value")?
        .parse()?;
    return Ok(kib * 1024);
}

fn limit_address_space(bytes: u64) -> Result<()> {
    let limit = libc::rlimit {
        rlim_cur: bytes as libc::rlim_t,
        rlim_max: bytes as libc::rlim_t,
    };
    // SAFETY: `limit` is a valid rlimit that lives through the call.
    let result = unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) };
    ensure!(
        result == 0,
        "setrlimit failed: {}",
        std::io::Error::last_os_error()
    );
    return Ok(());
}

/// The metainfo of a single file of one piece of 1 GiB, which has no data anywhere.
fn huge_piece_metainfo() -> Vec<u8> {
    let mut metainfo = Vec::new();
    metainfo.extend_from_slice(
        format!(
            "d4:infod6:lengthi{PIECE_LENGTH}e4:name1:x12:piece lengthi{PIECE_LENGTH}e6:pieces20:"
        )
        .as_bytes(),
    );
    metainfo.extend_from_slice(&[0xab; 20]);
    metainfo.extend_from_slice(b"ee");
    return metainfo;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_does_not_allocate_the_piece_it_is_getting() -> Result<()> {
    // The server has a few bytes of the file, nothing like what the torrent says. It holds its
    // answers: what is shown is the request, not what comes after it.
    let server = WebSeedServer::bind(
        std::net::Ipv4Addr::LOCALHOST.into(),
        vec![WebSeedFile::new(&["x"], vec![7; 4096])],
    )
    .await?;
    let _hold = server.hold_responses();

    let root = TempDir::new()?;
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;

    let before = status_bytes("VmSize")?;
    let peak_before = status_bytes("VmPeak")?;
    limit_address_space(before + HEADROOM)?;
    println!(
        "address space when the torrent is added: {} MiB, limit {} MiB",
        before >> 20,
        (before + HEADROOM) >> 20
    );

    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(huge_piece_metainfo()),
            Some(AddTorrentOptions {
                disable_trackers: true,
                web_seeds: Some(vec![server.base_url(&[])]),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the torrent was not added")?;

    // The web seed got as far as asking the server for the piece.
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        server.wait_for_requests(1),
    )
    .await
    .context("the web seed never asked the server")??;

    let requests = server.requests();
    ensure!(
        requests[0].range.as_deref() == Some("bytes=0-1073741823"),
        "{:?}",
        requests[0]
    );

    let peak_after = status_bytes("VmPeak")?;
    println!(
        "address space: {} MiB before, peak {} MiB after (the piece is {} MiB)",
        peak_before >> 20,
        peak_after >> 20,
        PIECE_LENGTH >> 20
    );
    // The process is alive, and so is the torrent.
    ensure!(handle.stats().live.is_some(), "the torrent is not live");
    session.shutdown().await?;
    return Ok(());
}
