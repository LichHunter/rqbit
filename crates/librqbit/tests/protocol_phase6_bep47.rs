#![allow(clippy::needless_return)]

//! BEP 47 download side: padding files are neither written nor requested, symlinks become real
//! relative symlinks without ever being opened as regular files, `x` sets the executable bit.
//!
//! The seed is scripted so that every `request` the downloader sends can be recorded.

#[allow(dead_code)]
mod common;

use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use common::{DEADLINE, LocalSession, completed};
use librqbit::{AddTorrent, AddTorrentOptions, ListenerMode, ManagedTorrent};
use librqbit_protocol_test_support::{
    content::deterministic_bytes,
    fixtures::{Bep47Entry, Bep47TorrentFixture},
    peer::{handshake, wire_message},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

const PIECE_LENGTH: usize = 65536;
const CHUNK: usize = 16384;
const PEER_DEADLINE: Duration = Duration::from_secs(10);

const ID_UNCHOKE: u8 = 1;
const ID_INTERESTED: u8 = 2;
const ID_BITFIELD: u8 = 5;
const ID_REQUEST: u8 = 6;
const ID_PIECE: u8 = 7;

fn path(components: &[&str]) -> Vec<String> {
    return components.iter().map(|c| (*c).to_owned()).collect();
}

/// Layout (bytes in the torrent's flat space):
///
/// ```text
///      0 ..  20000  dir/data.bin
///  20000 ..  65536  padding (path omitted)         piece 0
///  65536 ..  95536  bin/run.sh (x)
///  95536 .. 131072  padding (with .pad path)       piece 1
///     -          -  links/data-link -> dir/data.bin (length omitted)
/// 131072 .. 136072  docs/tail.txt
/// 136072 .. 262144  padding (path omitted)         piece 2 (tail) and piece 3 (all padding)
/// 262144 .. 262154  last.bin                       piece 4
/// ```
fn fixture() -> Result<Bep47TorrentFixture> {
    return Bep47TorrentFixture::new(
        "bep47-download",
        vec![
            Bep47Entry::File {
                path: path(&["dir", "data.bin"]),
                content: deterministic_bytes(1, 20000),
                executable: false,
            },
            Bep47Entry::Padding {
                length: 45536,
                with_path: false,
            },
            Bep47Entry::File {
                path: path(&["bin", "run.sh"]),
                content: deterministic_bytes(2, 30000),
                executable: true,
            },
            Bep47Entry::Padding {
                length: 35536,
                with_path: true,
            },
            Bep47Entry::Symlink {
                path: path(&["links", "data-link"]),
                target: path(&["dir", "data.bin"]),
                with_length: false,
            },
            Bep47Entry::File {
                path: path(&["docs", "tail.txt"]),
                content: deterministic_bytes(3, 5000),
                executable: false,
            },
            Bep47Entry::Padding {
                length: 126072,
                with_path: false,
            },
            Bep47Entry::File {
                path: path(&["last.bin"]),
                content: deterministic_bytes(4, 10),
                executable: false,
            },
        ],
        PIECE_LENGTH,
    );
}

type Requests = Arc<Mutex<Vec<(u32, u32, u32)>>>;

/// Seeds the whole fixture to anyone who connects, and records every `request` it receives.
struct ScriptedSeed {
    address: SocketAddr,
    requests: Requests,
    task: JoinHandle<()>,
}

impl ScriptedSeed {
    async fn start(fixture: &Bep47TorrentFixture) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let address = listener.local_addr()?;
        let requests = Requests::default();
        let stream = Arc::new(fixture.stream.clone());
        let info_hash = fixture.info_hash;
        let pieces = fixture.stream.len().div_ceil(PIECE_LENGTH);
        let task = tokio::spawn({
            let requests = requests.clone();
            async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        return;
                    };
                    let (stream, requests) = (stream.clone(), requests.clone());
                    tokio::spawn(async move {
                        let _ = Self::serve(socket, &stream, info_hash, pieces, &requests).await;
                    });
                }
            }
        });
        return Ok(Self {
            address,
            requests,
            task,
        });
    }

    async fn serve(
        mut socket: TcpStream,
        stream: &[u8],
        info_hash: [u8; 20],
        pieces: usize,
        requests: &Requests,
    ) -> Result<()> {
        let mut greeting = [0u8; 68];
        socket.read_exact(&mut greeting).await?;
        socket
            .write_all(&handshake(info_hash, [9; 20], [0; 8]))
            .await?;
        // Everything is available, including the piece that is pure padding.
        let mut bitfield = vec![0u8; pieces.div_ceil(8)];
        for piece in 0..pieces {
            bitfield[piece / 8] |= 0x80 >> (piece % 8);
        }
        socket
            .write_all(&wire_message(ID_BITFIELD, &bitfield))
            .await?;
        socket.write_all(&wire_message(ID_UNCHOKE, &[])).await?;
        loop {
            let mut length = [0u8; 4];
            socket.read_exact(&mut length).await?;
            let length = u32::from_be_bytes(length) as usize;
            if length == 0 {
                continue;
            }
            let mut frame = vec![0u8; length];
            socket.read_exact(&mut frame).await?;
            if frame[0] != ID_REQUEST {
                continue;
            }
            let index = u32::from_be_bytes(frame[1..5].try_into()?);
            let begin = u32::from_be_bytes(frame[5..9].try_into()?);
            let len = u32::from_be_bytes(frame[9..13].try_into()?);
            requests.lock().unwrap().push((index, begin, len));
            let start = index as usize * PIECE_LENGTH + begin as usize;
            let mut payload = Vec::new();
            payload.extend_from_slice(&index.to_be_bytes());
            payload.extend_from_slice(&begin.to_be_bytes());
            payload.extend_from_slice(&stream[start..start + len as usize]);
            socket.write_all(&wire_message(ID_PIECE, &payload)).await?;
        }
    }

    fn requests(&self) -> Vec<(u32, u32, u32)> {
        return self.requests.lock().unwrap().clone();
    }
}

impl Drop for ScriptedSeed {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The chunk-aligned requests a padding-aware client sends: every chunk of every piece, minus
/// the chunks lying entirely inside padding (and so minus pieces that are pure padding).
fn expected_requests(fixture: &Bep47TorrentFixture) -> BTreeSet<(u32, u32, u32)> {
    let padding = fixture.padding_ranges();
    let total = fixture.stream.len();
    let mut expected = BTreeSet::new();
    for piece in 0..total.div_ceil(PIECE_LENGTH) {
        let piece_start = piece * PIECE_LENGTH;
        let piece_end = (piece_start + PIECE_LENGTH).min(total);
        let mut begin = piece_start;
        while begin < piece_end {
            let end = (begin + CHUNK).min(piece_end);
            if !padding.iter().any(|p| p.start <= begin && end <= p.end) {
                expected.insert((
                    piece as u32,
                    (begin - piece_start) as u32,
                    (end - begin) as u32,
                ));
            }
            begin = end;
        }
    }
    return expected;
}

struct Download {
    session: LocalSession,
    handle: Arc<ManagedTorrent>,
    root: TempDir,
}

impl Download {
    async fn run(
        fixture: &Bep47TorrentFixture,
        seed: &ScriptedSeed,
        prepare: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<Self> {
        let root = TempDir::new()?;
        prepare(&root.path().join(&fixture.name))?;
        let session = LocalSession::new(root.path(), ListenerMode::TcpOnly, false).await?;
        let handle = timeout(
            DEADLINE,
            session.add_torrent(
                AddTorrent::from_bytes(fixture.metainfo.clone()),
                Some(AddTorrentOptions {
                    disable_trackers: true,
                    initial_peers: Some(vec![seed.address]),
                    ..Default::default()
                }),
            ),
        )
        .await
        .context("adding the BEP 47 torrent timed out")??
        .into_handle()
        .context("add returned no handle")?;
        completed(&handle).await?;
        return Ok(Self {
            session,
            handle,
            root,
        });
    }

    fn dir(&self, fixture: &Bep47TorrentFixture) -> std::path::PathBuf {
        return self.root.path().join(&fixture.name);
    }
}

fn regular_files(fixture: &Bep47TorrentFixture) -> Vec<(Vec<String>, &[u8])> {
    return fixture
        .entries
        .iter()
        .filter_map(|e| match e {
            Bep47Entry::File { path, content, .. } => Some((path.clone(), content.as_slice())),
            _ => None,
        })
        .collect();
}

async fn bep47_download(fixture: &Bep47TorrentFixture, seed: &ScriptedSeed) -> Result<Download> {
    let download = Download::run(fixture, seed, |_| Ok(())).await?;
    let dir = download.dir(fixture);

    // Regular files have the right bytes.
    for (components, content) in regular_files(fixture) {
        let file = components.iter().fold(dir.clone(), |p, c| p.join(c));
        let bytes = tokio::fs::read(&file)
            .await
            .with_context(|| format!("reading {}", file.display()))?;
        ensure!(bytes == content, "wrong content in {}", file.display());
    }

    // Padding files were never written to disk, not even the synthetic `.pad` ones.
    ensure!(!dir.join(".pad").exists(), ".pad directory was created");
    let mut stack = vec![dir.clone()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d)? {
            let entry = entry?;
            let name = entry.file_name();
            ensure!(name != ".pad", "padding file written at {:?}", entry.path());
            if entry.file_type()?.is_dir() {
                stack.push(entry.path());
            }
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = |p: &str| -> Result<u32> {
            return Ok(std::fs::metadata(dir.join(p))?.permissions().mode() & 0o7777);
        };
        let run = mode("bin/run.sh")?;
        ensure!(run & 0o100 != 0, "run.sh is not executable: {run:o}");
        ensure!(
            (run & 0o444) >> 2 == run & 0o111,
            "exec bits do not mirror read bits: {run:o}"
        );
        ensure!(
            mode("dir/data.bin")? & 0o111 == 0,
            "data.bin became executable"
        );

        let link = dir.join("links").join("data-link");
        ensure!(
            std::fs::symlink_metadata(&link)?.file_type().is_symlink(),
            "data-link is not a symlink"
        );
        ensure!(
            std::fs::read_link(&link)? == Path::new("../dir/data.bin"),
            "unexpected link target {:?}",
            std::fs::read_link(&link)?
        );
        // And it works through the link.
        let through = std::fs::read(&link)?;
        let (_, data) = &regular_files(fixture)[0];
        ensure!(
            through == *data,
            "reading through the symlink gave wrong bytes"
        );
    }

    // Everything verified, including the pure-padding piece 3 (zeros hash correctly).
    let hns = download
        .handle
        .live()
        .context("download is not live")?
        .get_hns()
        .context("no chunk state")?;
    ensure!(hns.needed_bytes == 0);
    ensure!(
        hns.have_bytes == fixture.stream.len() as u64,
        "have {} of {} bytes: the padding-only piece was not marked as had",
        hns.have_bytes,
        fixture.stream.len()
    );

    // The downloader never asked for bytes that only cover padding, and asked for the rest.
    let requests = seed.requests();
    let requested: BTreeSet<_> = requests.iter().copied().collect();
    ensure!(
        requested.len() == requests.len(),
        "some chunk was requested twice: {requests:?}"
    );
    ensure!(
        requested == expected_requests(fixture),
        "requests differ from the padding-aware expectation.\nrequested: {requested:?}\nexpected: {:?}",
        expected_requests(fixture)
    );
    return Ok(download);
}

/// We still service requests that cover padding, with zeros (BEP 47 backwards compatibility).
async fn serves_padding_ranges(fixture: &Bep47TorrentFixture, download: &Download) -> Result<()> {
    let address = download
        .session
        .listen_addr()
        .context("downloader has no listener")?;
    let mut socket = TcpStream::connect(address).await?;
    socket
        .write_all(&handshake(fixture.info_hash, [5; 20], [0; 8]))
        .await?;
    socket.write_all(&wire_message(ID_BITFIELD, &[0])).await?;
    socket.write_all(&wire_message(ID_INTERESTED, &[])).await?;
    let mut greeting = [0u8; 68];
    timeout(PEER_DEADLINE, socket.read_exact(&mut greeting)).await??;

    async fn frame(socket: &mut TcpStream) -> Result<Vec<u8>> {
        loop {
            let mut length = [0u8; 4];
            socket.read_exact(&mut length).await?;
            let length = u32::from_be_bytes(length) as usize;
            if length == 0 {
                continue;
            }
            let mut frame = vec![0u8; length];
            socket.read_exact(&mut frame).await?;
            return Ok(frame);
        }
    }

    timeout(PEER_DEADLINE, async {
        while frame(&mut socket).await?[0] != ID_UNCHOKE {}
        return Ok::<_, anyhow::Error>(());
    })
    .await
    .context("never unchoked")??;

    // Piece 0, third chunk: pure padding (bytes 32768..49152).
    let mut payload = Vec::new();
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(&(2 * CHUNK as u32).to_be_bytes());
    payload.extend_from_slice(&(CHUNK as u32).to_be_bytes());
    socket
        .write_all(&wire_message(ID_REQUEST, &payload))
        .await?;
    let piece = timeout(PEER_DEADLINE, async {
        loop {
            let f = frame(&mut socket).await?;
            if f[0] == ID_PIECE {
                return Ok::<_, anyhow::Error>(f);
            }
        }
    })
    .await
    .context("no piece answered the padding request")??;
    ensure!(piece.len() == 9 + CHUNK, "short padding answer");
    ensure!(piece[9..].iter().all(|b| *b == 0), "padding was not zeros");
    return Ok(());
}

/// Deleting the torrent with its files removes the symlink itself, never a followed target.
async fn delete_removes_the_link_but_not_its_target(
    fixture: &Bep47TorrentFixture,
    download: &Download,
) -> Result<()> {
    let dir = download.dir(fixture);
    let link = dir.join("links").join("data-link");
    let target_before = dir.join("dir").join("data.bin");
    ensure!(target_before.exists());
    timeout(
        DEADLINE,
        download.session.delete(download.handle.id().into(), true),
    )
    .await
    .context("delete timed out")??;
    ensure!(
        std::fs::symlink_metadata(&link).is_err(),
        "symlink was not deleted"
    );
    ensure!(
        !target_before.exists(),
        "regular files should be deleted too"
    );
    return Ok(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bep47_download_skips_padding_and_creates_symlinks() -> Result<()> {
    let fixture = fixture()?;
    let seed = ScriptedSeed::start(&fixture).await?;
    let result = timeout(Duration::from_secs(60), async {
        let download = bep47_download(&fixture, &seed).await?;
        serves_padding_ranges(&fixture, &download).await?;
        delete_removes_the_link_but_not_its_target(&fixture, &download).await?;
        return download.session.shutdown().await;
    })
    .await
    .context("scenario exceeded its deadline")
    .and_then(|r| r);
    return result;
}

/// Adding the torrent must not lose existing data: a regular file already sitting at the
/// symlink path stays as it is, and the torrent still completes.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn existing_file_at_symlink_path_is_preserved() -> Result<()> {
    let fixture = fixture()?;
    let seed = ScriptedSeed::start(&fixture).await?;
    let result = timeout(Duration::from_secs(60), async {
        let download = Download::run(&fixture, &seed, |dir| {
            std::fs::create_dir_all(dir.join("links"))?;
            std::fs::write(dir.join("links").join("data-link"), b"precious")?;
            return Ok(());
        })
        .await?;
        let link = download.dir(&fixture).join("links").join("data-link");
        ensure!(
            !std::fs::symlink_metadata(&link)?.file_type().is_symlink(),
            "an existing regular file was replaced by a symlink"
        );
        ensure!(
            std::fs::read(&link)? == b"precious",
            "existing file was modified"
        );
        for (components, content) in regular_files(&fixture) {
            let file = components
                .iter()
                .fold(download.dir(&fixture), |p, c| p.join(c));
            ensure!(std::fs::read(&file)? == content, "wrong bytes in {file:?}");
        }
        // Deleting the torrent with its files must not take the pre-existing file with it.
        timeout(
            DEADLINE,
            download.session.delete(download.handle.id().into(), true),
        )
        .await
        .context("delete timed out")??;
        ensure!(
            std::fs::read(&link)? == b"precious",
            "deleting the torrent removed a file it did not create"
        );
        return download.session.shutdown().await;
    })
    .await
    .context("scenario exceeded its deadline")
    .and_then(|r| r);
    return result;
}
