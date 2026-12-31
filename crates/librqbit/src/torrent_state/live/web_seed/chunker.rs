//! Cuts the bytes of a piece, as they come in pieces of any size, into the chunks that the rest of
//! the client works with.
//!
//! A web seed sends the bytes of a piece in the parts that its HTTP body arrives in, from one or
//! more files, with zeros in between where the torrent has padding. Writing and counting is done
//! per chunk (16 KiB, the last one of a piece may be shorter), so whatever arrives is put
//! together here. The most it holds is one chunk, whatever the length of the piece is.

use std::ops::Range;

use librqbit_core::lengths::ChunkInfo;

/// More bytes were given than the piece has.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("{extra} bytes more than the piece has")]
pub(super) struct TooMuchData {
    pub extra: usize,
}

/// Puts the bytes of one piece together into its chunks, in order.
///
/// ```text
/// let mut input: &[u8] = part;
/// while let Some((chunk, bytes)) = assembler.next_chunk(&mut input)? {
///     // write `bytes` as `chunk`
/// }
/// ```
///
/// A chunk that lies in one part is handed out from it without a copy. One that is split over
/// parts is collected in a buffer of the chunk's size.
pub(super) struct ChunkAssembler<I> {
    /// The chunk that is being collected; `None` when all of them are done.
    current: Option<ChunkInfo>,
    rest: I,
    /// The start of `current`, when it is split over parts.
    buffer: Vec<u8>,
    /// The buffer was handed out and is to be emptied before it is used again.
    buffer_handed_out: bool,
}

impl<I: Iterator<Item = ChunkInfo>> ChunkAssembler<I> {
    /// For a piece that is made of these chunks, in order.
    pub(super) fn new(mut chunks: I) -> Self {
        Self {
            current: chunks.next(),
            rest: chunks,
            buffer: Vec::new(),
            buffer_handed_out: false,
        }
    }

    /// Takes bytes from the front of `input`, up to the end of the chunk that is being collected.
    ///
    /// Gives the chunk when it is complete, and `None` when `input` is used up before that (what
    /// was taken is kept). Call it again until it gives `None`: more than one chunk may be in
    /// `input`.
    pub(super) fn next_chunk<'s, 'i: 's>(
        &'s mut self,
        input: &mut &'i [u8],
    ) -> Result<Option<(ChunkInfo, &'s [u8])>, TooMuchData> {
        if self.buffer_handed_out {
            self.buffer.clear();
            self.buffer_handed_out = false;
        }
        let Some(chunk) = self.current else {
            return match input.len() {
                0 => Ok(None),
                extra => Err(TooMuchData { extra }),
            };
        };
        let size = chunk.size as usize;
        let missing = size - self.buffer.len();

        if self.buffer.is_empty() && input.len() >= missing {
            let (bytes, rest) = input.split_at(missing);
            *input = rest;
            self.current = self.rest.next();
            return Ok(Some((chunk, bytes)));
        }

        let taken = missing.min(input.len());
        self.buffer.extend_from_slice(&input[..taken]);
        *input = &input[taken..];
        if self.buffer.len() < size {
            return Ok(None);
        }
        self.current = self.rest.next();
        self.buffer_handed_out = true;
        Ok(Some((chunk, &self.buffer)))
    }

    /// Whether every chunk was given.
    pub(super) fn is_complete(&self) -> bool {
        self.current.is_none()
    }
}

/// How many bytes of `chunk` (a range of the piece) come from the server, that is lie in
/// `from_server`: sorted ranges of the piece that are not padding. The zeros of padding are not
/// sent by anyone and so are not fetched bytes.
pub(super) fn bytes_from_server(from_server: &[Range<u64>], chunk: Range<u64>) -> u64 {
    let first = from_server.partition_point(|range| range.end <= chunk.start);
    from_server[first..]
        .iter()
        .take_while(|range| range.start < chunk.end)
        .map(|range| range.end.min(chunk.end) - range.start.max(chunk.start))
        .sum()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::cast_possible_truncation)]

    use librqbit_core::{constants::CHUNK_SIZE, lengths::Lengths};

    use super::*;

    #[test]
    fn only_the_bytes_that_the_server_sends_are_counted() {
        // 0..10 and 20..25 and 30..31 come from the server, the rest is padding.
        let ranges = [0..10, 20..25, 30..31];
        let count = |chunk: Range<u64>| bytes_from_server(&ranges, chunk);
        assert_eq!(count(0..10), 10);
        assert_eq!(count(0..40), 16);
        assert_eq!(count(5..22), 5 + 2);
        assert_eq!(count(10..20), 0);
        assert_eq!(count(9..21), 2);
        assert_eq!(count(25..30), 0);
        assert_eq!(count(24..31), 2);
        assert_eq!(count(31..100), 0);
        assert_eq!(count(0..0), 0);
        assert_eq!(bytes_from_server(&[], 0..10), 0);
        // Chunks that tile a piece add up to what the server sends.
        let total: u64 = (0..40).step_by(7).map(|s| count(s..(s + 7).min(40))).sum();
        assert_eq!(total, 16);
    }

    /// The `n`th byte of the test data: it does not repeat in a short period, so that a shifted
    /// or repeated byte shows.
    fn byte(n: u64) -> u8 {
        (n.wrapping_mul(2654435761) >> 7) as u8 ^ (n as u8)
    }

    fn data(len: u64) -> Vec<u8> {
        (0..len).map(byte).collect()
    }

    /// The chunks of piece 0 of a torrent that has just that piece.
    fn chunks_of(piece_len: u32) -> Vec<ChunkInfo> {
        let lengths = Lengths::new(u64::from(piece_len), piece_len).unwrap();
        lengths
            .iter_chunk_infos(lengths.validate_piece_index(0).unwrap())
            .collect()
    }

    /// Feeds `data` to an assembler in the parts that `splits` says (lengths, the last part takes
    /// what is left), and gives what came out.
    fn run(chunks: &[ChunkInfo], data: &[u8], splits: &[usize]) -> Vec<(ChunkInfo, Vec<u8>)> {
        let mut assembler = ChunkAssembler::new(chunks.iter().copied());
        let mut out = Vec::new();
        let mut rest = data;
        let mut splits = splits.iter().copied();
        while !rest.is_empty() {
            let take = splits.next().unwrap_or(rest.len()).min(rest.len());
            let (part, after) = rest.split_at(take);
            rest = after;
            let mut input = part;
            while let Some((chunk, bytes)) = assembler.next_chunk(&mut input).unwrap() {
                out.push((chunk, bytes.to_vec()));
            }
            assert!(input.is_empty(), "a part was not used up");
        }
        assert!(assembler.is_complete());
        out
    }

    fn expected(chunks: &[ChunkInfo], data: &[u8]) -> Vec<(ChunkInfo, Vec<u8>)> {
        chunks
            .iter()
            .map(|chunk| {
                let start = chunk.offset as usize;
                (*chunk, data[start..start + chunk.size as usize].to_vec())
            })
            .collect()
    }

    /// A small deterministic generator, so that the splits are the same on every run.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self, below: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 33) % below
        }
    }

    #[test]
    fn any_split_of_the_bytes_gives_the_same_chunks() {
        // Whole chunks, a short last chunk, and a piece shorter than a chunk.
        for piece_len in [
            CHUNK_SIZE,
            CHUNK_SIZE * 4,
            CHUNK_SIZE * 4 + 1,
            CHUNK_SIZE * 3 + 777,
            100,
            1,
        ] {
            let chunks = chunks_of(piece_len);
            let bytes = data(u64::from(piece_len));
            let want = expected(&chunks, &bytes);
            let mut random = Lcg(u64::from(piece_len));
            for round in 0..200 {
                let mut splits = Vec::new();
                let mut left = bytes.len();
                while left > 0 {
                    // Mostly small parts, now and then one that spans chunks.
                    let max = if round % 3 == 0 { 40_000 } else { 3000 };
                    let part = 1 + random.next(max) as usize;
                    splits.push(part);
                    left = left.saturating_sub(part);
                }
                assert_eq!(
                    run(&chunks, &bytes, &splits),
                    want,
                    "piece of {piece_len}, splits {splits:?}"
                );
            }
        }
    }

    #[test]
    fn one_byte_at_a_time_and_all_at_once_agree() {
        let piece_len = CHUNK_SIZE * 2 + 5;
        let chunks = chunks_of(piece_len);
        let bytes = data(u64::from(piece_len));
        let want = expected(&chunks, &bytes);
        assert_eq!(
            run(&chunks, &bytes, &vec![1; bytes.len()]),
            want,
            "byte by byte"
        );
        assert_eq!(run(&chunks, &bytes, &[]), want, "all at once");
    }

    #[test]
    fn a_part_that_ends_exactly_on_a_chunk_boundary_gives_the_chunk_at_once() {
        let piece_len = CHUNK_SIZE * 3;
        let chunks = chunks_of(piece_len);
        let bytes = data(u64::from(piece_len));
        let mut assembler = ChunkAssembler::new(chunks.iter().copied());
        for (index, chunk) in chunks.iter().enumerate() {
            let start = chunk.offset as usize;
            let mut input = &bytes[start..start + chunk.size as usize];
            let (got, block) = assembler.next_chunk(&mut input).unwrap().unwrap();
            assert_eq!(got, *chunk, "chunk {index}");
            assert_eq!(block, &bytes[start..start + chunk.size as usize]);
            assert!(input.is_empty());
            assert_eq!(assembler.next_chunk(&mut input).unwrap(), None);
        }
        assert!(assembler.is_complete());
    }

    #[test]
    fn a_boundary_one_byte_off_a_chunk_boundary_holds_the_byte_back() {
        let chunks = chunks_of(CHUNK_SIZE * 2);
        let bytes = data(u64::from(CHUNK_SIZE) * 2);
        let mut assembler = ChunkAssembler::new(chunks.iter().copied());
        let mut input = &bytes[..CHUNK_SIZE as usize - 1];
        assert_eq!(assembler.next_chunk(&mut input).unwrap(), None);
        assert!(input.is_empty());
        let mut input = &bytes[CHUNK_SIZE as usize - 1..CHUNK_SIZE as usize + 1];
        let (chunk, block) = assembler.next_chunk(&mut input).unwrap().unwrap();
        assert_eq!(chunk.chunk_index, 0);
        assert_eq!(block, &bytes[..CHUNK_SIZE as usize]);
        // The byte after the boundary is still in the input, for the next chunk.
        assert_eq!(input, &bytes[CHUNK_SIZE as usize..CHUNK_SIZE as usize + 1]);
    }

    /// Zero runs, as padding gives them, mixed with file bytes: chunks that are all zeros, that
    /// start in zeros and end in file bytes, and a run that spans several chunks.
    #[test]
    fn zero_runs_that_span_chunks_come_out_as_zero_chunks() {
        let piece_len = CHUNK_SIZE * 5 + 123;
        let chunks = chunks_of(piece_len);
        // 100 bytes of a file, then zeros up to the middle of the fourth chunk, then file bytes.
        let zeros_until = (CHUNK_SIZE * 3 + 4000) as usize;
        let mut bytes = data(u64::from(piece_len));
        for byte in &mut bytes[100..zeros_until] {
            *byte = 0;
        }
        let zeros = [0u8; CHUNK_SIZE as usize];
        let mut assembler = ChunkAssembler::new(chunks.iter().copied());
        let mut out: Vec<(ChunkInfo, Vec<u8>)> = Vec::new();
        let mut feed = |assembler: &mut ChunkAssembler<_>, mut input: &[u8]| {
            while let Some((chunk, block)) = assembler.next_chunk(&mut input).unwrap() {
                out.push((chunk, block.to_vec()));
            }
        };
        feed(&mut assembler, &bytes[..100]);
        let mut zero_run = zeros_until - 100;
        while zero_run > 0 {
            let part = zero_run.min(zeros.len());
            feed(&mut assembler, &zeros[..part]);
            zero_run -= part;
        }
        feed(&mut assembler, &bytes[zeros_until..]);
        assert!(assembler.is_complete());
        assert_eq!(out, expected(&chunks, &bytes));
        // The chunks that lie wholly in the run are zeros.
        assert!(out[1].1.iter().all(|byte| *byte == 0));
        assert!(out[2].1.iter().all(|byte| *byte == 0));
    }

    /// Many tiny files in one piece: the segments are a few bytes each.
    #[test]
    fn many_tiny_parts_in_one_piece() {
        let piece_len = CHUNK_SIZE * 2 + 9;
        let chunks = chunks_of(piece_len);
        let bytes = data(u64::from(piece_len));
        let mut random = Lcg(7);
        let mut splits = Vec::new();
        let mut left = bytes.len();
        while left > 0 {
            let part = 1 + random.next(5) as usize;
            splits.push(part);
            left = left.saturating_sub(part);
        }
        assert!(splits.len() > 10_000);
        assert_eq!(run(&chunks, &bytes, &splits), expected(&chunks, &bytes));
    }

    #[test]
    fn empty_input_gives_nothing_and_keeps_what_it_has() {
        let chunks = chunks_of(CHUNK_SIZE);
        let bytes = data(u64::from(CHUNK_SIZE));
        let mut assembler = ChunkAssembler::new(chunks.iter().copied());
        let mut empty: &[u8] = &[];
        assert_eq!(assembler.next_chunk(&mut empty).unwrap(), None);
        let mut input = &bytes[..10];
        assert_eq!(assembler.next_chunk(&mut input).unwrap(), None);
        let mut empty: &[u8] = &[];
        assert_eq!(assembler.next_chunk(&mut empty).unwrap(), None);
        assert!(!assembler.is_complete());
        let mut input = &bytes[10..];
        let (_, block) = assembler.next_chunk(&mut input).unwrap().unwrap();
        assert_eq!(block, &bytes[..]);
        assert!(assembler.is_complete());
    }

    #[test]
    fn more_bytes_than_the_piece_has_is_an_error_and_not_swallowed() {
        let chunks = chunks_of(100);
        let bytes = data(130);
        let mut assembler = ChunkAssembler::new(chunks.iter().copied());
        let mut input = &bytes[..];
        let (_, block) = assembler.next_chunk(&mut input).unwrap().unwrap();
        assert_eq!(block.len(), 100);
        assert_eq!(
            assembler.next_chunk(&mut input),
            Err(TooMuchData { extra: 30 })
        );
        // Also when the extra bytes come in a later part.
        let mut input = &bytes[..1];
        assert_eq!(
            assembler.next_chunk(&mut input),
            Err(TooMuchData { extra: 1 })
        );
    }

    #[test]
    fn the_buffer_never_holds_more_than_a_chunk() {
        let piece_len = CHUNK_SIZE * 64;
        let chunks = chunks_of(piece_len);
        let bytes = data(u64::from(piece_len));
        let mut assembler = ChunkAssembler::new(chunks.iter().copied());
        let mut largest = 0;
        for part in bytes.chunks(1000) {
            let mut input = part;
            while assembler.next_chunk(&mut input).unwrap().is_some() {}
            largest = largest.max(assembler.buffer.capacity());
        }
        assert!(assembler.is_complete());
        assert!(largest <= 2 * CHUNK_SIZE as usize, "{largest}");
    }

    #[test]
    fn it_is_complete_only_when_the_last_byte_was_given() {
        let piece_len = CHUNK_SIZE * 2 + 50;
        let chunks = chunks_of(piece_len);
        let bytes = data(u64::from(piece_len));
        let mut assembler = ChunkAssembler::new(chunks.iter().copied());
        assert!(!assembler.is_complete());
        let mut input = &bytes[..bytes.len() - 1];
        while assembler.next_chunk(&mut input).unwrap().is_some() {}
        assert!(!assembler.is_complete());
        let mut input = &bytes[bytes.len() - 1..];
        while assembler.next_chunk(&mut input).unwrap().is_some() {}
        assert!(assembler.is_complete());
    }
}
