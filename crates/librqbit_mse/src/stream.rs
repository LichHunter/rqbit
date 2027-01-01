//! The stream wrappers: what a connection is read and written through once the handshake is done.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::Rc4;

/// How much of what a caller writes is encrypted at once.
const WRITE_CHUNK: usize = 16 * 1024;

/// How the read side of a connection goes on after the handshake: the bytes the handshake read
/// past its end, already as they are to be read, and the cipher the rest is decrypted with
/// (none if the payload is plain).
#[derive(Debug)]
pub struct ReadHalf {
    pub(crate) prefix: Vec<u8>,
    pub(crate) rc4: Option<Rc4>,
}

impl ReadHalf {
    /// Whether wrapping would change nothing: no bytes to give first and nothing to decrypt. The
    /// connection can then be used as it is, with whatever it can do that a wrapper cannot.
    pub fn is_transparent(&self) -> bool {
        self.prefix.is_empty() && self.rc4.is_none()
    }

    /// Wrap the connection's read half.
    pub fn wrap<R: AsyncRead + Unpin>(self, inner: R) -> MseReader<R> {
        MseReader {
            inner,
            prefix: self.prefix,
            prefix_at: 0,
            rc4: self.rc4,
        }
    }
}

/// How the write side goes on after the handshake: the cipher everything is encrypted with
/// (none if the payload is plain).
#[derive(Debug)]
pub struct WriteHalf {
    pub(crate) rc4: Option<Rc4>,
}

impl WriteHalf {
    /// Whether wrapping would change nothing: the payload is plain.
    pub fn is_transparent(&self) -> bool {
        self.rc4.is_none()
    }

    /// Wrap the connection's write half.
    pub fn wrap<W: AsyncWrite + Unpin>(self, inner: W) -> MseWriter<W> {
        MseWriter {
            inner,
            rc4: self.rc4,
            pending: Vec::new(),
            sent: 0,
            accepted: 0,
        }
    }
}

/// The read half of a connection: the bytes of a prefix first, then the connection, decrypted
/// if it is encrypted.
///
/// With no prefix and no cipher it is the connection itself; the listener uses it that way
/// ([`MseReader::replay`]) to give back the bytes it had to read to tell an MSE connection from
/// a plain one.
#[derive(Debug)]
pub struct MseReader<R> {
    inner: R,
    prefix: Vec<u8>,
    prefix_at: usize,
    rc4: Option<Rc4>,
}

impl<R: AsyncRead + Unpin> MseReader<R> {
    /// `prefix` (bytes already taken off the connection, not to be decrypted) and then `inner`.
    pub fn replay(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            inner,
            prefix,
            prefix_at: 0,
            rc4: None,
        }
    }

    /// Whether anything of the prefix is left to read.
    pub fn has_prefix_left(&self) -> bool {
        self.prefix_at < self.prefix.len()
    }

    /// The connection under it, for what only it can do (reading in several buffers at once).
    /// Reading from it directly skips the prefix and the decryption: only for a reader that has
    /// neither left, see [`MseReader::is_transparent`].
    pub fn inner_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Whether reading through it is the same as reading the connection: nothing is left of the
    /// prefix and nothing is encrypted.
    pub fn is_transparent(&self) -> bool {
        !self.has_prefix_left() && self.rc4.is_none()
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for MseReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.has_prefix_left() {
            let left = &this.prefix[this.prefix_at..];
            let n = left.len().min(buf.remaining());
            buf.put_slice(&left[..n]);
            this.prefix_at += n;
            if !this.has_prefix_left() {
                this.prefix = Vec::new();
                this.prefix_at = 0;
            }
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        if let Some(rc4) = &mut this.rc4 {
            rc4.apply(&mut buf.filled_mut()[before..]);
        }
        Poll::Ready(Ok(()))
    }
}

/// The write half of a connection, encrypting what is written if the stream is encrypted.
///
/// Every byte the caller gives is encrypted once, in order, and written whole before the write
/// is reported: when the connection accepts only a part of it (a full socket buffer) the rest is
/// kept and written first, and the write stays pending until it is done. The key stream advances
/// exactly as far as the bytes that are on their way, however the connection splits them.
///
/// A write that is dropped while pending must not be followed by a different one: the bytes it
/// had encrypted are still to go out, and the next write finishes them.
#[derive(Debug)]
pub struct MseWriter<W> {
    inner: W,
    rc4: Option<Rc4>,
    /// Cipher text that is not yet all written, from `sent` on.
    pending: Vec<u8>,
    sent: usize,
    /// How many bytes of the caller's buffer `pending` was made from.
    accepted: usize,
}

impl<W: AsyncWrite + Unpin> MseWriter<W> {
    /// Write what is left of the cipher text.
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.pending.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        self.pending.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for MseWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(rc4) = &mut this.rc4 else {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        };
        if this.pending.is_empty() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let n = buf.len().min(WRITE_CHUNK);
            this.pending.extend_from_slice(&buf[..n]);
            rc4.apply(&mut this.pending);
            this.sent = 0;
            this.accepted = n;
        }
        ready!(this.drain(cx))?;
        Poll::Ready(Ok(std::mem::take(&mut this.accepted).min(buf.len())))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
