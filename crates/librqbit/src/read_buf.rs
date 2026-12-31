use std::{future::Future, io::IoSliceMut, time::Duration};

use crate::{Error, Result};
use crate::{
    peer_connection::with_timeout, type_aliases::BoxAsyncReadVectored,
    vectored_traits::AsyncReadVectoredExt,
};
use futures::TryFutureExt;
use peer_binary_protocol::{Handshake, Message, MessageDeserializeError};
use tokio::{io::AsyncReadExt, time::Instant};

// This should be greater than MAX_MSG_LEN
const BUFLEN: usize = 0x8000; // 32kb

/// A ringbuffer for reading bittorrent messages from socket.
/// Messages may thus span 2 slices (notably, Piece message and UtMetadata messages), which is reflected in their contents.
pub struct ReadBuf {
    buf: Box<[u8; BUFLEN]>,
    start: usize,
    len: usize,
}

/// Advance by N bytes. A macro so that existing field-level
/// borrows are understood by the borrow checker.
macro_rules! advance {
    ($self:expr, $len:expr) => {
        $self.len = $self.len.saturating_sub($len);
        $self.start = ($self.start + $len) % BUFLEN;
    };
}

/// Convert readbuf into 2 slices. A macro so that field-level
/// borrows are understood by the borrow checker.
macro_rules! as_slices {
    ($self:expr) => {{
        let (first, second) = $self.as_slice_ranges();
        (&$self.buf[first], &$self.buf[second])
    }};
}

/// Read deadlines for an established peer connection.
///
/// A socket read is allowed to wait `idle` while we expect nothing from the peer, but only
/// `short` once data is expected from it (we have outstanding requests, or the read is in
/// the middle of a message). `expecting_data` is re-evaluated while the read is pending, so
/// a request sent while the reader is already waiting switches it to the short deadline.
pub(crate) struct ReadTimeouts<F> {
    pub short: Duration,
    pub idle: Duration,
    pub expecting_data: F,
}

impl<F: Fn() -> bool> ReadTimeouts<F> {
    /// How often a pending read re-checks `expecting_data`.
    #[allow(clippy::needless_return)]
    fn poll_slice(&self) -> Duration {
        return (self.short / 4).clamp(Duration::from_millis(10), Duration::from_secs(1));
    }

    /// Drive `fut` (a single socket read) under the deadline policy.
    ///
    /// The deadline is `idle` from the start of the read. Once data is expected (either
    /// `force_short` or `expecting_data()`), it becomes `short` counted from the moment the
    /// expectation was first observed, but never later than the idle deadline. The
    /// expectation is polled in slices of `poll_slice()` so that no extra plumbing is needed
    /// between the request sender and the reader; the short deadline therefore starts at most
    /// one slice (at most 1 s) late when a request goes out during an idle wait.
    #[cfg(not(feature = "miri"))]
    async fn read_with_deadline<T>(
        &self,
        force_short: bool,
        fut: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let started = Instant::now();
        // A misconfigured idle timeout must never be tighter than the short one.
        let idle_deadline = started + self.idle.max(self.short);
        let slice = self.poll_slice();
        let mut expecting_since: Option<Instant> = None;
        tokio::pin!(fut);
        loop {
            let now = Instant::now();
            if force_short || (self.expecting_data)() {
                expecting_since.get_or_insert(now);
            } else {
                expecting_since = None;
            }
            let deadline = match expecting_since {
                Some(since) => idle_deadline.min(since + self.short),
                None => idle_deadline,
            };
            if now >= deadline {
                return Err(Error::Timeout("reading"));
            }
            tokio::select! {
                biased;
                result = &mut fut => return result,
                _ = tokio::time::sleep_until(deadline.min(now + slice)) => {}
            }
        }
    }

    #[cfg(feature = "miri")]
    async fn read_with_deadline<T>(
        &self,
        _force_short: bool,
        fut: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        return fut.await;
    }
}

impl ReadBuf {
    pub fn new() -> Self {
        Self {
            buf: Box::new([0u8; BUFLEN]),
            start: 0,
            len: 0,
        }
    }

    /// Read the BT handshake.
    /// This MUST be run as the first operation on the buffer.
    ///
    /// The handshake may come in as many reads as the network makes of it: reading goes on until
    /// all 68 bytes are there, and the bytes that follow it in the same reads stay in the buffer.
    /// The whole wait is bounded by `timeout`. A stream that is not a handshake is refused at the
    /// first byte that shows it, without waiting for the rest (see [`Handshake::check_prefix`]).
    pub async fn read_handshake(
        &mut self,
        conn: &mut BoxAsyncReadVectored,
        timeout: Duration,
    ) -> Result<Handshake> {
        with_timeout("reading", timeout, async {
            self.start = 0;
            self.len = 0;
            loop {
                let read = conn
                    .read(&mut self.buf[self.len..])
                    .map_err(Error::ReadHandshake)
                    .await?;
                if read == 0 {
                    return Err(Error::PeerDisconnectedReadingHandshake);
                }
                self.len += read;
                match Handshake::deserialize(&self.buf[..self.len]) {
                    Ok((handshake, size)) => {
                        self.advance(size);
                        return Ok(handshake);
                    }
                    Err(MessageDeserializeError::NotEnoughData(..)) => {
                        Handshake::check_prefix(&self.buf[..self.len])
                            .map_err(Error::DeserializeHandshake)?;
                    }
                    Err(error) => return Err(Error::DeserializeHandshake(error)),
                }
            }
        })
        .await
    }

    fn is_contiguous(&self) -> bool {
        self.start + self.len == (self.start + self.len) % BUFLEN
    }

    // In rare cases, we might need to make the buffer contiguous, as the message
    // parsing code won't work with a split ringbuffer. Only "bitfield" and "extended" messages
    // need contiguous buffers.
    // "Bitfield" however is always sent early, so in practice it won't ever happen. For "extended"
    // in practice, it would rarely happen with UtMetadata::Data messages if the split happens to land
    // in the middle of bencoded data (as we only can deserialize bencode from a single slice).
    fn make_contiguous(&mut self) -> Result<()> {
        if self.is_contiguous() {
            #[allow(clippy::cast_possible_truncation)]
            return Err(Error::BugReadBufMakeContiguous {
                start: self.start as u16,
                len: self.len as u16,
            });
        }

        // This should be so rare that it's not worth writing complex in-place code.
        // See the source in VecDequeue::make_contiguous to see how involved it would be
        // otherwise.
        let mut new = [0u8; BUFLEN];
        let (first, second) = as_slices!(self);
        new[..first.len()].copy_from_slice(first);
        new[first.len()..first.len() + second.len()].copy_from_slice(second);
        *self.buf = new;
        self.start = 0;
        Ok(())
    }

    /// Convert into 2 slices (as ranges).
    fn as_slice_ranges(&self) -> (std::ops::Range<usize>, std::ops::Range<usize>) {
        // These .min() calls are for asm to be branchless and the code panicless.
        let len = self.len.min(BUFLEN);
        let start = self.start.min(BUFLEN);

        let first_len = len.min(BUFLEN - start);
        let first = start..start + first_len;
        let second = 0..len.saturating_sub(first_len);
        (first, second)
    }

    fn advance(&mut self, len: usize) {
        advance!(self, len);
    }

    fn is_full(&self) -> bool {
        self.len == BUFLEN
    }

    /// Get a part of the buffer for reading into.
    fn unfilled_ioslices(&mut self) -> [IoSliceMut<'_>; 2] {
        let write_start = (self.start.saturating_add(self.len)) % BUFLEN;
        let available_len = BUFLEN.saturating_sub(self.len);
        let first_len = (BUFLEN.saturating_sub(write_start)).min(available_len);
        let second_len = available_len.saturating_sub(first_len);

        let (second, first) = self.buf.split_at_mut(write_start);

        let first_len = first_len.min(first.len());
        let second_len = second_len.min(second.len());
        [
            IoSliceMut::new(&mut first[..first_len]),
            IoSliceMut::new(&mut second[..second_len]),
        ]
    }

    /// Read a message with a single fixed timeout per socket read.
    #[cfg(test)]
    pub async fn read_message(
        &mut self,
        conn: &mut BoxAsyncReadVectored,
        timeout: Duration,
    ) -> Result<Message<'_>> {
        return self
            .read_message_with(
                conn,
                &ReadTimeouts {
                    short: timeout,
                    idle: timeout,
                    expecting_data: || true,
                },
            )
            .await;
    }

    /// Read a message into the buffer, try to deserialize it and call the callback on it.
    pub(crate) async fn read_message_with<F: Fn() -> bool>(
        &mut self,
        conn: &mut BoxAsyncReadVectored,
        timeouts: &ReadTimeouts<F>,
    ) -> Result<Message<'_>> {
        loop {
            let err = {
                // A workaround for borrow-checker not understanding early returns.
                //
                // A stacked reborrow of self. After this block we either return from
                // the function, or the block returns an owned error.
                //
                // Safety: there's nothing inherently unsafe here, this is just a
                // borrow checker workaround. However to ensure we respect aliasing
                // rules (&mut references are exclusive), there's a miri test below.
                //
                // In this case, 2 &mut references DO exist lexically, but in reality the
                // latter one is a reborrow that ends with the block.
                //
                // Run with `cargo +nightly miri test -p librqbit --features miri test_read_buf_miri -- --nocapture --ignore`
                let this = unsafe { &mut *(self as *mut Self) };
                let (first, second) = as_slices!(this);
                match Message::deserialize(first, second) {
                    Ok((msg, size)) => {
                        advance!(this, size);
                        return Ok(msg);
                    }
                    Err(e) => e,
                }
            };

            match err {
                MessageDeserializeError::NotEnoughData(mut need_additional_bytes, ..) => {
                    while need_additional_bytes > 0 {
                        if self.is_full() {
                            return Err(Error::ReadBufFull {
                                #[allow(clippy::cast_possible_truncation)]
                                need_additional_bytes: need_additional_bytes as u16,
                            });
                        }
                        // A partially received message must complete promptly, whatever
                        // the idle policy says.
                        let mid_message = self.len > 0;
                        let size = timeouts
                            .read_with_deadline(
                                mid_message,
                                conn.read_vectored(&mut self.unfilled_ioslices())
                                    .map_err(Error::Write),
                            )
                            .await?;
                        if size == 0 {
                            return Err(Error::PeerDisconnected);
                        }
                        self.len += size;
                        need_additional_bytes = need_additional_bytes.saturating_sub(size)
                    }
                }
                MessageDeserializeError::NeedContiguous => {
                    self.make_contiguous()?;
                    continue;
                }
                e => return Err(Error::Deserialize(e)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use librqbit_core::constants::CHUNK_SIZE;
    use peer_binary_protocol::{
        MAX_MSG_LEN, Message, Piece,
        extended::{
            ExtendedMessage, PeerExtendedMessageIds,
            ut_metadata::{UtMetadata, UtMetadataData},
        },
    };
    use std::{net::Ipv4Addr, task::Poll, time::Duration};
    use tokio::io::{AsyncRead, AsyncWriteExt};

    use crate::{
        tests::test_util::setup_test_logging, type_aliases::BoxAsyncReadVectored,
        vectored_traits::AsyncReadVectored,
    };

    use super::{BUFLEN, ReadBuf};

    #[test]
    fn test_ringbuf_ranges() {
        let mut b = ReadBuf::new();
        assert_eq!(b.as_slice_ranges(), (0..0, 0..0));

        b.start = 10;
        b.len = 10;
        assert_eq!(b.as_slice_ranges(), (10..20, 0..0));

        b.start = BUFLEN - 100;
        b.len = 100;
        assert_eq!(b.as_slice_ranges(), (BUFLEN - 100..BUFLEN, 0..0));

        b.start = BUFLEN - 100;
        b.len = 120;
        assert_eq!(b.as_slice_ranges(), (BUFLEN - 100..BUFLEN, 0..20));

        b.start = BUFLEN - 100;
        b.len = BUFLEN;
        assert_eq!(b.as_slice_ranges(), (BUFLEN - 100..BUFLEN, 0..BUFLEN - 100));
    }

    #[test]
    fn test_ringbuf_advance() {
        let mut b = ReadBuf::new();

        b.start = 10;
        b.len = 10;
        assert_eq!(b.as_slice_ranges(), (10..20, 0..0));
        b.advance(5);
        assert_eq!(b.as_slice_ranges(), (15..20, 0..0));

        b.start = BUFLEN - 5;
        b.len = 10;
        assert_eq!(b.as_slice_ranges(), (BUFLEN - 5..BUFLEN, 0..5));
        b.advance(5);
        assert_eq!(b.as_slice_ranges(), (0..5, 0..0));
    }

    #[test]
    fn test_ringbuf_make_contiguous() {
        let mut b = ReadBuf::new();
        assert!(b.is_contiguous());
        assert!(b.make_contiguous().is_err());

        fn fill(buf: &mut [u8], value: u8) {
            for b in buf.iter_mut() {
                *b = value;
            }
        }

        fill(&mut b.buf[BUFLEN - 100..], 42);
        fill(&mut b.buf[..200], 43);
        b.start = BUFLEN - 100;
        b.len = 300;
        assert!(!b.is_contiguous());
        assert!(b.make_contiguous().is_ok());
        assert_eq!(b.len, 300);
        assert_eq!(b.start, 0);
        assert_eq!(&b.buf[..100], &[42u8; 100]);
        assert_eq!(&b.buf[100..300], &[43u8; 200]);
        assert_eq!(&b.buf[300..], &[0u8; BUFLEN - 300]);
    }

    #[test]
    fn test_unfilled_ioslices() {
        ReadBuf::new();

        fn offset(buf: &ReadBuf, s: *const u8, len: usize) -> std::ops::Range<usize> {
            if len == 0 {
                return 0..0;
            }
            let offset = unsafe { s.byte_offset_from(buf.buf.as_ptr()) } as usize;
            offset..offset + len
        }

        fn offsets(
            buf: &ReadBuf,
            ioslices: [(*const u8, usize); 2],
        ) -> [std::ops::Range<usize>; 2] {
            [
                offset(buf, ioslices[0].0, ioslices[0].1),
                offset(buf, ioslices[1].0, ioslices[1].1),
            ]
        }

        #[track_caller]
        fn assert_one(start: usize, len: usize, ranges: [std::ops::Range<usize>; 2]) {
            let mut b = ReadBuf::new();
            b.start = start;
            b.len = len;
            let [f, s] = b.unfilled_ioslices();
            let slices = [(f.as_ptr(), f.len()), (s.as_ptr(), s.len())];
            assert_eq!(offsets(&b, slices), ranges)
        }

        // full
        assert_one(0, BUFLEN, [0..0, 0..0]);
        assert_one(100, BUFLEN, [0..0, 0..0]);
        assert_one(BUFLEN, BUFLEN, [0..0, 0..0]);

        // start=0
        assert_one(0, 100, [100..BUFLEN, 0..0]);
        assert_one(0, BUFLEN - 100, [BUFLEN - 100..BUFLEN, 0..0]);
        assert_one(0, BUFLEN - 1, [BUFLEN - 1..BUFLEN, 0..0]);

        // start=N
        assert_one(100, 100, [200..BUFLEN, 0..100]);
        assert_one(100, BUFLEN - 100, [0..100, 0..0]);
        assert_one(100, BUFLEN - 101, [BUFLEN - 1..BUFLEN, 0..100]);

        // start=BUFLEN-1
        assert_one(BUFLEN - 1, 100, [99..BUFLEN - 1, 0..0]);
    }

    #[tokio::test]
    async fn can_read_long_metainfo_correctly() {
        setup_test_logging();
        let reader = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = reader.local_addr().unwrap().port();
        let mut writer = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap()
            .into_split()
            .1;

        const ITERATIONS: u32 = 4096;

        let reader = async {
            let reader = reader.accept().await.unwrap().0.into_split().0;
            let mut reader: BoxAsyncReadVectored = Box::new(reader);
            let mut rb = ReadBuf::new();

            for piece in 0..ITERATIONS {
                let msg = rb
                    .read_message(&mut reader, Duration::from_millis(1000))
                    .await
                    .unwrap();
                let utdata = match msg {
                    Message::Extended(ExtendedMessage::UtMetadata(UtMetadata::Data(utdata))) => {
                        utdata
                    }
                    other => panic!("expected utdata, got {other:?}"),
                };
                assert_eq!(utdata.len(), CHUNK_SIZE as usize);
                assert_eq!(utdata.piece(), piece);
                #[allow(clippy::cast_possible_truncation)]
                let expected_byte = { piece as u8 };
                let all_good = utdata
                    .as_double_buf()
                    .get()
                    .into_iter()
                    .flatten()
                    .all(|b| *b == expected_byte);
                if !all_good {
                    panic!("broken data");
                }
            }
        };

        let pext = PeerExtendedMessageIds::my();
        let writer = async {
            let mut sbuf = [0u8; MAX_MSG_LEN];
            let mut pbuf = [0u8; CHUNK_SIZE as usize];
            for piece in 0..ITERATIONS {
                #[allow(clippy::cast_possible_truncation)]
                for b in pbuf.iter_mut() {
                    *b = piece as u8;
                }
                let len = Message::Extended(ExtendedMessage::UtMetadata(UtMetadata::Data(
                    UtMetadataData::from_bytes(piece, CHUNK_SIZE * ITERATIONS, pbuf[..].into()),
                )))
                .serialize(&mut sbuf, &|| pext)
                .unwrap();
                writer.write_all(&sbuf[..len]).await.unwrap();
            }
        };

        tokio::join!(reader, writer);
    }

    /// A stream that gives `step` bytes of `data` per read, then `end`.
    struct Dribble {
        data: Vec<u8>,
        at: usize,
        step: usize,
        end: End,
    }

    enum End {
        /// The end of the stream.
        Eof,
        /// Nothing more, ever, and no end either.
        Silence,
    }

    impl AsyncRead for Dribble {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let this = self.get_mut();
            let left = this.data.len() - this.at;
            if left == 0 {
                return match this.end {
                    End::Eof => Poll::Ready(Ok(())),
                    End::Silence => Poll::Pending,
                };
            }
            let n = this.step.min(left).min(buf.remaining());
            buf.put_slice(&this.data[this.at..this.at + n]);
            this.at += n;
            Poll::Ready(Ok(()))
        }
    }

    fn dribble(data: Vec<u8>, step: usize, end: End) -> BoxAsyncReadVectored {
        use crate::vectored_traits::AsyncReadVectoredIntoCompat;
        Box::new(
            Dribble {
                data,
                at: 0,
                step,
                end,
            }
            .into_vectored_compat(),
        )
    }

    fn handshake() -> (peer_binary_protocol::Handshake, Vec<u8>) {
        use librqbit_core::hash_id::Id20;
        let handshake =
            peer_binary_protocol::Handshake::new(Id20::new([7; 20]), Id20::new([9; 20]))
                .with_fast(true);
        let mut bytes = vec![0u8; 68];
        assert_eq!(handshake.serialize_unchecked_len(&mut bytes), 68);
        (handshake, bytes)
    }

    const READ: Duration = Duration::from_secs(2);

    /// However the network cuts the handshake, it is the same handshake.
    #[tokio::test]
    async fn a_handshake_that_arrives_in_pieces_is_read() {
        let (expected, bytes) = handshake();
        for step in [1, 2, 7, 19, 20, 21, 48, 67, 68, 1000] {
            let mut conn = dribble(bytes.clone(), step, End::Silence);
            let got = ReadBuf::new()
                .read_handshake(&mut conn, READ)
                .await
                .unwrap_or_else(|e| panic!("{step} bytes per read: {e:#}"));
            assert_eq!(got, expected, "{step} bytes per read");
        }
    }

    /// What comes after the handshake in the same reads is not lost.
    #[tokio::test]
    async fn the_bytes_after_a_handshake_stay_in_the_buffer() {
        let (expected, mut bytes) = handshake();
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        for step in [1, 5, 69, 70, 1000] {
            let mut conn = dribble(bytes.clone(), step, End::Eof);
            let mut rb = ReadBuf::new();
            assert_eq!(
                rb.read_handshake(&mut conn, READ).await.unwrap(),
                expected,
                "{step} bytes per read"
            );
            let message = rb.read_message(&mut conn, READ).await.unwrap();
            assert!(
                matches!(message, Message::KeepAlive),
                "{step} bytes per read: {message:?}"
            );
        }
    }

    /// A peer that goes away in the middle of its handshake is a disconnect, not a handshake
    /// that is not valid.
    #[tokio::test]
    async fn a_stream_that_ends_inside_a_handshake_is_a_disconnect() {
        let (_, bytes) = handshake();
        for cut in [0, 1, 19, 20, 67] {
            let mut conn = dribble(bytes[..cut].to_vec(), 5, End::Eof);
            let error = ReadBuf::new()
                .read_handshake(&mut conn, READ)
                .await
                .expect_err("a cut handshake was accepted");
            assert!(
                matches!(error, crate::Error::PeerDisconnectedReadingHandshake),
                "cut at {cut}: {error:#}"
            );
        }
    }

    /// A stream that does not start like a handshake is refused when the byte that shows it
    /// arrives, without waiting for 68 bytes that may never come: the listener tells an
    /// obfuscated stream from a plain one with this.
    #[tokio::test]
    async fn a_stream_that_does_not_start_like_a_handshake_is_refused_at_once() {
        let (_, good) = handshake();
        let mut wrong_length = good.clone();
        wrong_length[0] = 20;
        let mut wrong_text = good.clone();
        wrong_text[10] ^= 1;
        for (name, bytes) in [("length", wrong_length), ("text", wrong_text)] {
            // Up to the wrong byte and nothing after it: no end of stream either.
            let end = if name == "length" { 1 } else { 11 };
            let mut conn = dribble(bytes[..end].to_vec(), 3, End::Silence);
            let error = ReadBuf::new()
                .read_handshake(&mut conn, READ)
                .await
                .expect_err("a wrong handshake was accepted");
            // Not "not enough data": the wrong byte itself is the reason.
            assert!(
                matches!(
                    error,
                    crate::Error::DeserializeHandshake(
                        peer_binary_protocol::MessageDeserializeError::HandshakePstrWrongLength(_)
                            | peer_binary_protocol::MessageDeserializeError::HandshakePstrWrongContent
                    )
                ),
                "wrong {name}: {error:#}"
            );
        }
    }

    /// A handshake that stops short and stays silent times out.
    #[tokio::test]
    async fn a_handshake_that_stops_short_and_stays_silent_times_out() {
        let (_, bytes) = handshake();
        let mut conn = dribble(bytes[..30].to_vec(), 4, End::Silence);
        let error = ReadBuf::new()
            .read_handshake(&mut conn, Duration::from_millis(50))
            .await
            .expect_err("a short handshake was accepted");
        assert!(matches!(error, crate::Error::Timeout(_)), "{error:#}");
    }

    /// A test to prove that unsafe usage in read_buf is not UB.
    #[test]
    #[ignore = "run with --features=miri only, doesn't work with tokio"]
    fn test_read_buf_miri() {
        struct BufWrap(std::vec::IntoIter<u8>);
        impl AsyncRead for BufWrap {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                unimplemented!("don't need this")
            }
        }

        impl AsyncReadVectored for BufWrap {
            fn poll_read_vectored(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                vec: &mut [std::io::IoSliceMut<'_>],
            ) -> Poll<std::io::Result<usize>> {
                // Yield one byte at a time to ensure that all code paths are executed
                // (both NotEnoughData and Ok).
                let this = self.get_mut();
                let byte = match this.0.next() {
                    Some(byte) => byte,
                    None => return Poll::Ready(Ok(0)),
                };
                let target = vec.iter_mut().find(|s| !s.is_empty()).unwrap();
                target[0] = byte;
                Poll::Ready(Ok(1))
            }
        }

        let mut rb = ReadBuf::new();
        rb.start = BUFLEN - 15;

        let mut src = {
            let mut buf = vec![0u8; 64];
            let piece = Message::Piece(Piece::from_data(42, 43, b"hello"));
            let len = piece.serialize(&mut buf, &|| Default::default()).unwrap();
            buf.truncate(len);
            Box::new(BufWrap(buf.into_iter())) as BoxAsyncReadVectored
        };

        pollster::block_on(async {
            let msg = rb.read_message(&mut src, Duration::ZERO).await.unwrap();
            match msg {
                Message::Piece(p) => {
                    assert_eq!(p.index, 42);
                    assert_eq!(p.begin, 43);
                    assert_eq!(p.data(), (b"he".as_slice(), b"llo".as_slice()));
                }
                _ => unreachable!(),
            }
            assert!(matches!(
                rb.read_message(&mut src, Duration::ZERO)
                    .await
                    .expect_err("expected error"),
                crate::Error::PeerDisconnected,
            ));
        })
    }
}
