//! The stream wrappers against connections that behave as badly as connections do: a write that
//! takes a few bytes, a write that is not ready, a read that gives a byte.

use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{
    Rc4,
    stream::{MseReader, MseWriter, ReadHalf, WriteHalf},
};

fn key() -> [u8; 20] {
    std::array::from_fn(|i| 0x40 + i as u8)
}

fn text(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 13 + i / 251) as u8).collect()
}

fn encrypted(text: &[u8]) -> Vec<u8> {
    let mut data = text.to_vec();
    Rc4::for_mse(&key()).apply(&mut data);
    data
}

/// A write half that takes at most `limit` bytes at a time and is not ready every other time it
/// is asked (and then wakes the task, as a real one does when it is).
struct Trickle {
    written: Arc<Mutex<Vec<u8>>>,
    limit: usize,
    calls: usize,
    /// Fail the write that has this number (counting from 1) with `Ok(0)`.
    zero_at: Option<usize>,
    flushed: Arc<Mutex<bool>>,
}

impl Trickle {
    fn new(limit: usize) -> (Self, Arc<Mutex<Vec<u8>>>) {
        let written = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                written: written.clone(),
                limit,
                calls: 0,
                zero_at: None,
                flushed: Arc::new(Mutex::new(false)),
            },
            written,
        )
    }
}

impl AsyncWrite for Trickle {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.calls += 1;
        if self.calls % 2 == 1 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if self.zero_at == Some(self.calls / 2) {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(self.limit);
        self.written.lock().unwrap().extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        *self.flushed.lock().unwrap() = true;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A read half that gives at most `limit` bytes per read, and is not ready every other time.
struct Dribble {
    data: Vec<u8>,
    at: usize,
    limit: usize,
    polls: usize,
}

impl Dribble {
    fn new(data: Vec<u8>, limit: usize) -> Self {
        Self {
            data,
            at: 0,
            limit,
            polls: 0,
        }
    }
}

impl AsyncRead for Dribble {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.polls += 1;
        if self.polls % 2 == 1 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let n = (self.data.len() - self.at)
            .min(self.limit)
            .min(buf.remaining());
        buf.put_slice(&self.data[self.at..self.at + n]);
        self.at += n;
        Poll::Ready(Ok(()))
    }
}

fn writer<W: AsyncWrite + Unpin>(inner: W, encrypt: bool) -> MseWriter<W> {
    WriteHalf {
        rc4: encrypt.then(|| Rc4::for_mse(&key())),
    }
    .wrap(inner)
}

/// Whatever the connection takes of each write, and however the caller cuts its text, the bytes
/// that come out are the text's cipher text: the key stream moves one step for each byte that is
/// written, and not for those that are tried again.
#[tokio::test]
async fn the_cipher_text_is_the_same_whatever_the_connection_takes() {
    let text = text(70_000);
    let expected = encrypted(&text);
    for take in [1, 2, 3, 255, 1000, 16 * 1024, 1 << 20] {
        for cut in [1, 5, 1024, 16 * 1024, 16 * 1024 + 1, 40_000, 70_000] {
            let (inner, written) = Trickle::new(take);
            let mut writer = writer(inner, true);
            for part in text.chunks(cut) {
                writer.write_all(part).await.unwrap();
            }
            writer.flush().await.unwrap();
            assert!(
                *written.lock().unwrap() == expected,
                "the connection takes {take}, the text is written in pieces of {cut}"
            );
        }
    }
}

/// A write reports the bytes of the caller's text it is responsible for, which is all it was
/// given up to a chunk, and none are lost to the connection's habit of taking few.
#[tokio::test]
async fn a_write_reports_what_it_took_and_it_is_sent() {
    let (inner, written) = Trickle::new(3);
    let mut writer = writer(inner, true);
    let first = writer.write(b"0123456789").await.unwrap();
    assert_eq!(first, 10, "all of a short write");
    // The whole of it is on its way before the write is reported.
    assert_eq!(written.lock().unwrap().len(), 10);
    let big = text(40_000);
    let second = writer.write(&big).await.unwrap();
    assert_eq!(second, 16 * 1024, "at most one chunk at a time");
    assert_eq!(written.lock().unwrap().len(), 10 + 16 * 1024);
    assert_eq!(writer.write(b"").await.unwrap(), 0);
}

/// With nothing to encrypt, the wrapper is the connection: what it takes is what is reported.
#[tokio::test]
async fn a_plain_writer_passes_writes_through() {
    let (inner, written) = Trickle::new(4);
    let mut writer = writer(inner, false);
    assert_eq!(writer.write(b"abcdefghij").await.unwrap(), 4);
    assert_eq!(&*written.lock().unwrap(), b"abcd");
    writer.write_all(b"efghij").await.unwrap();
    assert_eq!(&*written.lock().unwrap(), b"abcdefghij");
}

/// Flush and shutdown finish what is left, and flush reaches the connection.
#[tokio::test]
async fn flush_and_shutdown_reach_the_connection() {
    let (inner, written) = Trickle::new(2);
    let flushed = inner.flushed.clone();
    let mut writer = writer(inner, true);
    writer.write_all(b"flush me").await.unwrap();
    writer.flush().await.unwrap();
    assert!(*flushed.lock().unwrap());
    writer.shutdown().await.unwrap();
    assert_eq!(*written.lock().unwrap(), encrypted(b"flush me"));
}

/// A connection that takes nothing is an error and not a loop.
#[tokio::test]
async fn a_connection_that_takes_zero_bytes_is_an_error() {
    let (mut inner, _) = Trickle::new(8);
    inner.zero_at = Some(1);
    let mut writer = writer(inner, true);
    let error = writer.write_all(b"never goes").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WriteZero);
}

/// Reading gives the cipher text's plain text however the connection cuts it, and the prefix
/// (bytes the handshake read past its end) comes first and is not decrypted again.
#[tokio::test]
async fn the_reader_decrypts_whatever_the_cuts_and_gives_the_prefix_first() {
    let text = text(30_000);
    let prefix = b"already plain".to_vec();
    for give in [1, 3, 1000, 100_000] {
        for ask in [1, 2, 7, 4096, 100_000] {
            let mut reader = ReadHalf {
                prefix: prefix.clone(),
                rc4: Some(Rc4::for_mse(&key())),
            }
            .wrap(Dribble::new(encrypted(&text), give));
            let mut got = Vec::new();
            let mut buffer = vec![0u8; ask];
            while got.len() < prefix.len() + text.len() {
                let n = reader.read(&mut buffer).await.unwrap();
                assert!(n > 0, "the end came early");
                got.extend_from_slice(&buffer[..n]);
            }
            assert_eq!(&got[..prefix.len()], &prefix[..]);
            assert!(
                got[prefix.len()..] == text[..],
                "the connection gives {give}, the reader asks {ask}"
            );
        }
    }
}

/// A half is transparent exactly when wrapping it would do nothing.
#[test]
fn halves_say_whether_they_do_anything() {
    let rc4 = || Some(Rc4::for_mse(&key()));
    assert!(
        ReadHalf {
            prefix: vec![],
            rc4: None
        }
        .is_transparent()
    );
    assert!(
        !ReadHalf {
            prefix: vec![1],
            rc4: None
        }
        .is_transparent()
    );
    assert!(
        !ReadHalf {
            prefix: vec![],
            rc4: rc4()
        }
        .is_transparent()
    );
    assert!(
        !ReadHalf {
            prefix: vec![1],
            rc4: rc4()
        }
        .is_transparent()
    );
    assert!(WriteHalf { rc4: None }.is_transparent());
    assert!(!WriteHalf { rc4: rc4() }.is_transparent());
}

/// The end of the connection is the end of the reader, after the prefix.
#[tokio::test]
async fn the_reader_ends_where_the_connection_ends() {
    let mut reader = ReadHalf {
        prefix: b"abc".to_vec(),
        rc4: Some(Rc4::for_mse(&key())),
    }
    .wrap(Dribble::new(encrypted(b"def"), 10));
    let mut all = Vec::new();
    reader.read_to_end(&mut all).await.unwrap();
    assert_eq!(all, b"abcdef");
}

/// Without a cipher the reader is the connection with the prefix in front: the listener's way of
/// giving back the bytes it had to look at.
#[tokio::test]
async fn replay_gives_the_bytes_back_in_front_of_the_connection() {
    let mut reader = MseReader::replay(b"\x13Bit".to_vec(), Dribble::new(b"Torrent".to_vec(), 2));
    assert!(reader.has_prefix_left());
    assert!(!reader.is_transparent());
    let mut all = Vec::new();
    reader.read_to_end(&mut all).await.unwrap();
    assert_eq!(all, b"\x13BitTorrent");
    assert!(!reader.has_prefix_left());
    assert!(
        reader.is_transparent(),
        "nothing left to do but read the connection"
    );

    let reader = MseReader::replay(Vec::new(), Dribble::new(b"x".to_vec(), 1));
    assert!(reader.is_transparent());
    let encrypted = ReadHalf {
        prefix: Vec::new(),
        rc4: Some(Rc4::for_mse(&key())),
    }
    .wrap(Dribble::new(Vec::new(), 1));
    assert!(!encrypted.is_transparent());
}
