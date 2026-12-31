#![allow(clippy::needless_return)]
#![cfg(target_os = "linux")]

//! A web seed must not hold a batch in memory.
//!
//! A batch is several pieces got with one request, and what `max_batch_bytes` allows is up to
//! the user: with a large value the answer to a request is as big as hundreds of pieces. A
//! client that read the answer (or a piece of it) into one buffer would need that much memory
//! for it. One that streams the answer in chunks, writes each as it comes and checks each piece
//! as it ends, needs the same memory for a batch of any size.
//!
//! This is a test binary of its own with ONE test, because the limit on the address space is the
//! whole process's.
//!
//! The file is 512 MiB in 32 pieces, got with ONE request. The test server copies the part of
//! the file that it answers with (it is in this process too), so the address space is limited to
//! what it is when the torrent is added plus [`HEADROOM`]: room for that copy and for the
//! streaming client, and not for a buffer of the batch on top of them.

#[allow(dead_code)]
mod common;

use std::io::Read;

use anyhow::{Context, Result, ensure};
use common::{LocalSession, completed};
use librqbit::{AddTorrent, AddTorrentOptions, ListenerMode, WebSeedOptions};
use librqbit_protocol_test_support::{fixtures::TorrentFixture, web_seed::WebSeedServer};
use tempfile::TempDir;

const PIECE_LENGTH: usize = 16 << 20;
const PIECES: usize = 32;
const BATCH: u64 = (PIECE_LENGTH * PIECES) as u64;

/// How much more address space than the process has when the torrent is added it may get.
///
/// The server's copy of the answer is [`BATCH`] (512 MiB). What the streaming client needs beyond
/// that, thread stacks and buffers, was 4 MiB when measured (the peak of the address space grew
/// by 516 MiB), with the allocator made predictable as below; with every thread's own arena it
/// is more than 100 MiB. A client that buffers the batch needs 512 MiB more than the server's
/// copy, so 800 MiB is 284 MiB more than the streaming client needs and 228 MiB less than the
/// buffering one: neither a bigger process nor a slower machine can make this pass or fail by
/// accident.
const HEADROOM: u64 = 800 << 20;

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

/// One arena for the allocator: by default every thread that allocates gets one of its own,
/// which takes 64 MiB of address space each, however little it uses. How many threads there are
/// is not up to the test, and the limit is on address space, so this would make the number that
/// the test measures depend on that.
///
/// And every block of a megabyte or more is a mapping of its own that is returned when it is
/// freed. By default the threshold for that rises with the size of the blocks that were freed,
/// and a process that has handled a few 16 MiB blocks keeps the next ones in its heap, where what
/// is freed is not returned (the address space of the test would grow with the size of the file
/// and not with what is in use).
fn make_the_allocator_predictable() -> Result<()> {
    // SAFETY: `mallopt` only sets a parameter of the allocator.
    let (arenas, threshold) = unsafe {
        (
            libc::mallopt(libc::M_ARENA_MAX, 1),
            libc::mallopt(libc::M_MMAP_THRESHOLD, 1 << 20),
        )
    };
    ensure!(arenas == 1 && threshold == 1, "mallopt failed");
    return Ok(());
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_seed_streams_a_batch_that_does_not_fit_in_the_memory_it_may_use() -> Result<()> {
    make_the_allocator_predictable()?;
    let fixture = TorrentFixture::single_file("big.bin", 91, PIECE_LENGTH * PIECES, PIECE_LENGTH)?;
    let server = WebSeedServer::single_file(&fixture, &[]).await?;
    let root = TempDir::new()?;
    let session = LocalSession::new_with_web_seeds(
        root.path(),
        ListenerMode::TcpOnly,
        false,
        ([127, 0, 0, 1], 0).into(),
        WebSeedOptions {
            max_batch_bytes: BATCH,
            ..Default::default()
        },
    )
    .await?;

    let before = status_bytes("VmSize")?;
    let peak_before = status_bytes("VmPeak")?;
    limit_address_space(before + HEADROOM)?;

    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                disable_trackers: true,
                web_seeds: Some(vec![server.base_url(&[])]),
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("the torrent was not added")?;
    completed(&handle).await?;

    let peak_after = status_bytes("VmPeak")?;
    println!(
        "address space: {} MiB when the torrent was added (peak {} MiB before), peak {} MiB after, the batch is {} MiB",
        before >> 20,
        peak_before >> 20,
        peak_after >> 20,
        BATCH >> 20
    );
    // The whole file came in one request.
    let requests = server.requests();
    ensure!(requests.len() == 1, "{requests:#?}");
    ensure!(
        requests[0].range.as_deref() == Some(&format!("bytes=0-{}", BATCH - 1)),
        "{:?}",
        requests[0]
    );

    // The file is right: compared a megabyte at a time, as reading all of it is more than the
    // limit allows.
    let mut file = std::fs::File::open(root.path().join("big.bin"))?;
    let mut block = vec![0u8; 1 << 20];
    for (index, expected) in fixture.content.chunks(1 << 20).enumerate() {
        let block = &mut block[..expected.len()];
        file.read_exact(block)?;
        ensure!(block == expected, "the file differs in megabyte {index}");
    }
    session.shutdown().await?;
    return Ok(());
}
