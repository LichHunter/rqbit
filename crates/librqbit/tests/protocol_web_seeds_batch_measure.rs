#![allow(clippy::needless_return)]
//! The measurement that `WebSeedOptions::max_batch_bytes` has its default from: the requests and
//! the wall time (median of 5) of the download of a file from a web seed on loopback, for several
//! values of the option. It asserts nothing about time, so it is not run with the others:
//!
//! ```text
//! cargo test -p librqbit --test protocol_web_seeds_batch_measure -- --ignored --nocapture
//! ```
//!
//! It prints a line `MEASURE ...` for every combination.

use std::time::Instant;

use anyhow::{Context, Result};
use librqbit::{AddTorrent, AddTorrentOptions, Session, SessionOptions, WebSeedOptions};
use librqbit_protocol_test_support::{
    fixtures::{MultiFileTorrentFixture, TorrentFixture},
    web_seed::WebSeedServer,
};
use tempfile::TempDir;

async fn run(metainfo: Vec<u8>, max_batch_bytes: u64) -> Result<std::time::Duration> {
    let root = TempDir::new()?;
    let session = Session::new_with_opts(
        root.path().to_owned(),
        SessionOptions {
            dht: None,
            persistence: None,
            listen: None,
            disable_trackers: true,
            disable_local_service_discovery: true,
            allow_local_web_seeds: true,
            web_seed: WebSeedOptions {
                max_batch_bytes,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await?;
    let started = Instant::now();
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(metainfo),
            Some(AddTorrentOptions {
                disable_trackers: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("not added")?;
    tokio::time::timeout(
        std::time::Duration::from_secs(120),
        handle.wait_until_completed(),
    )
    .await??;
    let elapsed = started.elapsed();
    session.stop().await;
    Ok(elapsed)
}

fn median(mut v: Vec<std::time::Duration>) -> std::time::Duration {
    v.sort();
    v[v.len() / 2]
}

#[ignore = "a measurement, not a test: run it by name"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn measure() -> Result<()> {
    let caps: [(&str, u64); 6] = [
        ("per piece (0)", 0),
        ("1 MiB", 1 << 20),
        ("4 MiB", 4 << 20),
        ("16 MiB", 16 << 20),
        ("64 MiB", 64 << 20),
        ("unbounded", u64::MAX),
    ];
    let mut report = Vec::new();
    for (label, piece_length, pieces) in [
        ("single 64 x 256KiB", 256 * 1024, 64usize),
        ("single 256 x 16KiB", 16 * 1024, 256),
        ("single 256 x 64KiB", 64 * 1024, 256),
    ] {
        for (cap_label, cap) in caps {
            let mut times = Vec::new();
            let mut requests = 0;
            for _ in 0..5 {
                let fixture =
                    TorrentFixture::single_file("a.bin", 5, pieces * piece_length, piece_length)?;
                let server = WebSeedServer::single_file(&fixture, &[]).await?;
                let fixture = fixture.with_url_list(vec![server.base_url(&[])]);
                times.push(run(fixture.metainfo.clone(), cap).await?);
                requests = server.request_count();
            }
            let line = format!(
                "{label} cap={cap_label}: requests={requests} median={:?}",
                median(times)
            );
            eprintln!("MEASURE {line}");
            report.push(line);
        }
    }
    for (cap_label, cap) in caps {
        let mut times = Vec::new();
        let mut requests = 0;
        for _ in 0..5 {
            let fixture =
                MultiFileTorrentFixture::new("m", 9, &[8, 8, 8, 8, 8, 8, 8, 8], 256 * 1024)?;
            let server = WebSeedServer::multi_file(&fixture, &[]).await?;
            let fixture = fixture.with_url_list(vec![server.base_url(&[])]);
            times.push(run(fixture.metainfo.clone(), cap).await?);
            requests = server.request_count();
        }
        report.push(format!(
            "multi 8 files x 8 pieces x 256KiB cap={cap_label}: requests={requests} median={:?}",
            median(times)
        ));
    }
    for line in report {
        println!("MEASURE {line}");
    }
    Ok(())
}
