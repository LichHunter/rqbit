#![allow(clippy::needless_return)]

//! File names of a torrent, through `Session::add_torrent`: the names that name a place outside
//! the download folder never write anything outside it, and the names that only Windows
//! does not like (`a:b`, `CON`, `x.`) are ordinary files here.

#[allow(dead_code)]
mod common;

use std::path::Path;

use anyhow::{Context, Result, ensure};
use common::{LocalSession, completed};
use librqbit::{AddTorrent, AddTorrentOptions, ListenerMode};
use librqbit_protocol_test_support::{
    content::deterministic_bytes,
    fixtures::{Bep47Entry, Bep47TorrentFixture},
};
use tempfile::TempDir;

fn bencode_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(bytes);
}

/// A multi-file torrent of 16 KiB pieces whose files are zeros, with these raw paths. A file
/// whose path ends in `l:` is a symlink to the path after it (to keep this short, links are
/// not used here).
fn torrent_with_paths(paths: &[&[&[u8]]]) -> Vec<u8> {
    let length = 16384usize;
    let mut info = b"d5:filesl".to_vec();
    for path in paths {
        info.extend_from_slice(format!("d6:lengthi{length}e4:pathl").as_bytes());
        for component in *path {
            bencode_bytes(&mut info, component);
        }
        info.extend_from_slice(b"ee");
    }
    info.extend_from_slice(b"e4:name6:nasty!12:piece lengthi16384e6:pieces");
    info.extend_from_slice(format!("{}:", paths.len() * 20).as_bytes());
    for _ in paths {
        // The hash of 16 KiB of zeros: the content is never checked in these tests.
        info.extend_from_slice(&[0u8; 20]);
    }
    info.push(b'e');
    let mut torrent = b"d4:info".to_vec();
    torrent.extend_from_slice(&info);
    torrent.push(b'e');
    return torrent;
}

/// The download folder is `base/out/dl`: two levels of `..` from a file still end up inside
/// `base`, and `base` holds nothing else than `out` when nothing escaped.
async fn add_into_dl(
    session: &LocalSession,
    base: &Path,
    torrent: Vec<u8>,
) -> Result<librqbit::AddTorrentResponse> {
    let output_folder = base.join("out").join("dl");
    return session
        .add_torrent(
            AddTorrent::from_bytes(torrent),
            Some(AddTorrentOptions {
                output_folder: Some(output_folder.to_string_lossy().into_owned()),
                disable_trackers: true,
                ..Default::default()
            }),
        )
        .await;
}

fn entries_of(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    return names;
}

fn nothing_escaped(base: &Path) -> Result<()> {
    ensure!(
        entries_of(base) == ["out"],
        "something was created next to the output folder: {:?}",
        entries_of(base)
    );
    ensure!(
        entries_of(&base.join("out")) == ["dl"] || entries_of(&base.join("out")).is_empty(),
        "something was created in the output folder's parent: {:?}",
        entries_of(&base.join("out"))
    );
    return Ok(());
}

/// `..` that a byte order mark or an escape sequence of the encoding hides. The checks of the
/// raw name don't see it, so what is on disk is decided by what the name decodes to.
const DOTDOT_ESCAPE: &[u8] = b"\x1b(B..";
const DOTDOT_UTF16LE: &[u8] = b"\xff\xfe.\x00.\x00";
const DOTDOT_UTF8_BOM: &[u8] = b"\xef\xbb\xbf..";

#[tokio::test(flavor = "multi_thread")]
async fn a_name_that_decodes_to_dotdot_writes_nothing_outside_the_download_folder() -> Result<()> {
    for (what, dotdot) in [
        ("ISO-2022-JP escape", DOTDOT_ESCAPE),
        ("UTF-16LE BOM", DOTDOT_UTF16LE),
        ("UTF-8 BOM", DOTDOT_UTF8_BOM),
    ] {
        let base = TempDir::new()?;
        std::fs::create_dir(base.path().join("out"))?;
        let session =
            LocalSession::new(&base.path().join("out"), ListenerMode::TcpOnly, false).await?;
        let torrent = torrent_with_paths(&[&[dotdot, dotdot, b"evil"]]);
        // Either refused, or kept as a harmless name: never a file outside.
        let result = add_into_dl(&session, base.path(), torrent).await;
        let outcome = result.as_ref().map(|_| ()).map_err(|e| format!("{e:#}"));
        nothing_escaped(base.path()).with_context(|| format!("{what}: {outcome:?}"))?;
        // The escape sequence is part of the encoding: that one is refused.
        if dotdot == DOTDOT_ESCAPE {
            ensure!(result.is_err(), "{what}: was added");
        }
        session.shutdown().await?;
    }
    return Ok(());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_nul_or_a_separator_in_a_name_is_refused_and_writes_nothing() -> Result<()> {
    for (what, path) in [
        ("NUL", &[&b"a\x00b"[..]][..]),
        ("slash", &[&b"../evil"[..]][..]),
        ("backslash", &[&b"..\\evil"[..]][..]),
        ("absolute", &[&b"/tmp/evil"[..]][..]),
        ("windows absolute", &[&b"C:\\evil"[..]][..]),
        ("dotdot", &[&b".."[..], &b"evil"[..]][..]),
    ] {
        let base = TempDir::new()?;
        std::fs::create_dir(base.path().join("out"))?;
        let session =
            LocalSession::new(&base.path().join("out"), ListenerMode::TcpOnly, false).await?;
        let result = add_into_dl(&session, base.path(), torrent_with_paths(&[path])).await;
        ensure!(result.is_err(), "{what}: was added");
        nothing_escaped(base.path()).with_context(|| what.to_owned())?;
        session.shutdown().await?;
    }
    return Ok(());
}

/// Names that Windows can't have are files like any other here: the download is verified from
/// the files that are on disk, and completes.
#[tokio::test(flavor = "multi_thread")]
async fn names_that_only_windows_dislikes_are_ordinary_files_on_linux() -> Result<()> {
    let names = [
        "a:b",
        "CON",
        "con.txt",
        "x.",
        "C:",
        "name:stream",
        "a<b>c",
        "nul",
    ];
    let entries: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(index, name)| Bep47Entry::File {
            path: vec!["dir".to_owned(), (*name).to_owned()],
            content: deterministic_bytes(index as u64 + 1, 20000),
            executable: false,
        })
        .collect();
    let fixture = Bep47TorrentFixture::new("linux-names", entries.clone(), 16384)?;

    let root = TempDir::new()?;
    let folder = root.path().join("linux-names").join("dir");
    std::fs::create_dir_all(&folder)?;
    for entry in &entries {
        if let Bep47Entry::File { path, content, .. } = entry {
            std::fs::write(folder.join(&path[1]), content)?;
        }
    }
    let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
    let handle = session
        .add_torrent(
            AddTorrent::from_bytes(fixture.metainfo.clone()),
            Some(AddTorrentOptions {
                overwrite: true,
                disable_trackers: true,
                ..Default::default()
            }),
        )
        .await?
        .into_handle()
        .context("no handle")?;
    completed(&handle).await?;
    // Every file is where the torrent says, under the name the torrent says, and nothing else.
    let mut on_disk = entries_of(&folder);
    on_disk.sort();
    let mut expected: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    expected.sort();
    ensure!(on_disk == expected, "{on_disk:?} != {expected:?}");
    ensure!(
        entries_of(root.path()) == ["linux-names"],
        "{:?}",
        entries_of(root.path())
    );
    session.shutdown().await?;
    return Ok(());
}
