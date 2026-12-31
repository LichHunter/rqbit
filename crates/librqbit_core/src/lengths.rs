use crate::{Error, constants::CHUNK_SIZE};

/// The highest `piece length` accepted, v1 and v2 alike (1 GiB). A whole piece is held in
/// memory while it is downloaded, so this bounds what a torrent can make a client allocate.
pub const MAX_PIECE_LENGTH: u64 = 1 << 30;

pub fn last_element_size<T>(total_length: T, piece_length: T) -> T
where
    T: std::ops::Rem<Output = T> + Default + Eq + Copy,
{
    let rem = total_length % piece_length;
    if rem == T::default() {
        return piece_length;
    }
    rem
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PieceInfo {
    pub piece_index: ValidPieceIndex,
    pub len: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChunkInfo {
    pub piece_index: ValidPieceIndex,

    // Index of chunk within the piece.
    pub chunk_index: u32,

    // Absolute chunk index if the first chunk of the first piece was 0.
    pub absolute_index: u32,
    pub size: u32,

    // Offset of chunk in bytes within the piece.
    pub offset: u32,
}

/// A byte range inside one piece that a remote peer asked us to upload.
///
/// BEP 3 lets a peer request any `begin`/`length` (length <= 16 KiB), so unlike
/// [`ChunkInfo`] this is not tied to rqbit's own 16 KiB chunk grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UploadRange {
    pub piece_index: ValidPieceIndex,
    // Offset of the range in bytes within the piece.
    pub offset: u32,
    pub size: u32,
}

impl From<ChunkInfo> for UploadRange {
    fn from(chunk: ChunkInfo) -> Self {
        Self {
            piece_index: chunk.piece_index,
            offset: chunk.offset,
            size: chunk.size,
        }
    }
}

/// Why an incoming `request` cannot be served from the piece layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UploadRangeError {
    #[error("piece index {0} is out of range")]
    InvalidPiece(u32),
    #[error("request length is zero")]
    ZeroLength,
    #[error("request length {0} is larger than {CHUNK_SIZE}")]
    TooLarge(u32),
    #[error("request range lies outside of the piece")]
    OutsidePiece,
}

#[derive(Debug, Clone, Copy)]
pub struct Lengths {
    // The total length of the torrent in bytes.
    total_length: u64,

    // The length in bytes of each piece (except the last one).
    piece_length: u32,

    // The id and length of the last piece (which may be truncated).
    last_piece_id: u32,
    last_piece_length: u32,

    // How many chunks are there per normal piece (except the last piece).
    chunks_per_piece: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ValidPieceIndex(u32);
impl std::fmt::Display for ValidPieceIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::fmt::Debug for ValidPieceIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

impl ValidPieceIndex {
    pub const fn get(&self) -> u32 {
        self.0
    }
    pub const fn get_usize(&self) -> usize {
        self.0 as usize
    }
}

impl Lengths {
    pub fn from_torrent<ByteBuf: AsRef<[u8]>>(
        torrent: &crate::torrent_metainfo::TorrentMetaV1Info<ByteBuf>,
    ) -> crate::Result<Lengths> {
        let mut total_length = 0u64;
        for file in torrent.iter_file_details_raw(encoding_rs::UTF_8)? {
            total_length = total_length
                .checked_add(file.len)
                .ok_or(Error::BadTorrentLengthOverflow)?;
        }
        Lengths::new(total_length, torrent.piece_length)
    }

    /// The piece space of `total_length` bytes cut into pieces of `piece_length` bytes.
    ///
    /// Refuses what the rest of the code can't represent, instead of panicking or wrapping
    /// around later: a piece length of 0 or above [`MAX_PIECE_LENGTH`] (which is also what
    /// bounds the memory that one piece takes), and a torrent with more than `u32::MAX`
    /// pieces or chunks. Non-powers of two are fine (BEP 3 doesn't ask for one).
    pub fn new(total_length: u64, piece_length: u32) -> crate::Result<Self> {
        if piece_length == 0 {
            return Err(Error::BadTorrentZeroPieceLength);
        }
        if piece_length as u64 > MAX_PIECE_LENGTH {
            return Err(Error::BadTorrentPieceLengthTooLarge {
                piece_length: piece_length as u64,
                max: MAX_PIECE_LENGTH,
            });
        }
        if total_length == 0 {
            return Err(Error::BadTorrentZeroLength);
        }
        let total_pieces =
            u32::try_from(total_length.div_ceil(piece_length as u64)).map_err(|_| {
                Error::BadTorrentTooManyPieces {
                    total_length,
                    piece_length,
                }
            })?;
        let last_piece_length = last_element_size(total_length, piece_length as u64) as u32;
        let chunks_per_piece = (piece_length as u64).div_ceil(CHUNK_SIZE as u64) as u32;

        // `total_chunks` and the absolute index of a chunk are `u32`s.
        let total_chunks = (total_pieces as u64 - 1) * chunks_per_piece as u64
            + (last_piece_length as u64).div_ceil(CHUNK_SIZE as u64);
        if total_chunks > u32::MAX as u64 {
            return Err(Error::BadTorrentTooManyChunks {
                total_length,
                piece_length,
            });
        }
        Ok(Self {
            piece_length,
            total_length,
            chunks_per_piece,
            last_piece_id: total_pieces - 1,
            last_piece_length,
        })
    }

    // How many bytes are required to store a bitfield where there's one bit for each piece.
    pub const fn piece_bitfield_bytes(&self) -> usize {
        self.total_pieces().div_ceil(8) as usize
    }

    // How many bytes are required to store a bitfield where there's one bit for each chunk.
    pub const fn chunk_bitfield_bytes(&self) -> usize {
        self.total_chunks().div_ceil(8) as usize
    }
    pub const fn total_length(&self) -> u64 {
        self.total_length
    }
    pub const fn validate_piece_index(&self, index: u32) -> Option<ValidPieceIndex> {
        if index > self.last_piece_id {
            return None;
        }
        Some(ValidPieceIndex(index))
    }
    pub fn try_validate_piece_index(&self, index: u32) -> crate::Result<ValidPieceIndex> {
        self.validate_piece_index(index)
            .ok_or(Error::InvalidPieceIndex(index))
    }
    pub const fn default_piece_length(&self) -> u32 {
        self.piece_length
    }
    pub const fn default_chunks_per_piece(&self) -> u32 {
        self.chunks_per_piece
    }
    pub const fn total_chunks(&self) -> u32 {
        // TODO: test
        self.last_piece_id * self.default_chunks_per_piece()
            + self.chunks_per_piece(self.last_piece_id())
    }
    pub const fn last_piece_id(&self) -> ValidPieceIndex {
        ValidPieceIndex(self.last_piece_id)
    }
    pub const fn total_pieces(&self) -> u32 {
        self.last_piece_id + 1
    }
    pub const fn piece_length(&self, index: ValidPieceIndex) -> u32 {
        if index.0 == self.last_piece_id {
            return self.last_piece_length;
        }
        self.piece_length
    }
    pub const fn chunk_absolute_offset(&self, chunk_info: &ChunkInfo) -> u64 {
        self.piece_offset(chunk_info.piece_index) + chunk_info.offset as u64
    }
    pub const fn upload_range_absolute_offset(&self, range: &UploadRange) -> u64 {
        self.piece_offset(range.piece_index) + range.offset as u64
    }
    pub const fn piece_offset(&self, index: ValidPieceIndex) -> u64 {
        index.0 as u64 * self.piece_length as u64
    }

    pub fn iter_piece_infos(&self) -> impl Iterator<Item = PieceInfo> + 'static {
        let last_id = self.last_piece_id;
        let last_len = self.last_piece_length;
        let pl = self.piece_length;
        (0..self.total_pieces()).map(move |idx| PieceInfo {
            piece_index: ValidPieceIndex(idx),
            len: if idx == last_id { last_len } else { pl },
        })
    }

    // A helper to iterate over pieces in a file.
    pub fn iter_pieces_within_offset(&self, offset_bytes: u64, len: u64) -> std::ops::Range<u32> {
        // Validation and correction
        let offset_bytes = offset_bytes.min(self.total_length);
        let end_bytes = offset_bytes.saturating_add(len).min(self.total_length);

        let start_piece_id = (offset_bytes / self.piece_length as u64) as u32;
        let end_piece_id = if end_bytes == offset_bytes {
            start_piece_id
        } else {
            end_bytes.div_ceil(self.piece_length as u64) as u32
        };
        start_piece_id..end_piece_id
    }

    pub fn iter_chunk_infos(&self, index: ValidPieceIndex) -> impl Iterator<Item = ChunkInfo> {
        let mut remaining = self.piece_length(index);
        let absolute_offset = index.0 * self.chunks_per_piece;
        (0u32..).scan(0, move |offset, idx| {
            if remaining == 0 {
                return None;
            }
            let s = std::cmp::min(remaining, CHUNK_SIZE);
            let result = ChunkInfo {
                piece_index: index,
                chunk_index: idx,
                absolute_index: absolute_offset + idx,
                size: s,
                offset: *offset,
            };
            *offset += s;
            remaining -= s;
            Some(result)
        })
    }

    pub fn chunk_info_from_received_data(
        &self,
        piece_index: ValidPieceIndex,
        begin: u32,
        chunk_size: u32,
    ) -> Option<ChunkInfo> {
        let index = begin / CHUNK_SIZE;
        let expected_chunk_size = self.chunk_size(piece_index, index)?;
        let offset = self.chunk_offset_in_piece(piece_index, index)?;
        if offset != begin {
            return None;
        }
        if expected_chunk_size != chunk_size {
            return None;
        }
        let absolute_index = self.chunks_per_piece * piece_index.get() + index;
        Some(ChunkInfo {
            piece_index,
            chunk_index: index,
            size: chunk_size,
            offset,
            absolute_index,
        })
    }

    /// Validates a peer's `request` for upload (BEP 3).
    ///
    /// Any `begin` is accepted as long as `0 < length <= 16 KiB` and the whole
    /// range lies inside the piece. Intentionally separate from
    /// [`Self::chunk_info_from_received_data`], which stays strict because it is
    /// used to match the chunks rqbit itself requested.
    pub fn upload_range(
        &self,
        piece: u32,
        begin: u32,
        length: u32,
    ) -> Result<UploadRange, UploadRangeError> {
        let piece_index = self
            .validate_piece_index(piece)
            .ok_or(UploadRangeError::InvalidPiece(piece))?;
        if length == 0 {
            return Err(UploadRangeError::ZeroLength);
        }
        if length > CHUNK_SIZE {
            return Err(UploadRangeError::TooLarge(length));
        }
        let end = begin
            .checked_add(length)
            .ok_or(UploadRangeError::OutsidePiece)?;
        if end > self.piece_length(piece_index) {
            return Err(UploadRangeError::OutsidePiece);
        }
        Ok(UploadRange {
            piece_index,
            offset: begin,
            size: length,
        })
    }

    pub const fn chunk_range(&self, index: ValidPieceIndex) -> std::ops::Range<usize> {
        let start = index.0 * self.chunks_per_piece;
        let end = start + self.chunks_per_piece(index);
        start as usize..end as usize
    }
    pub const fn chunks_per_piece(&self, index: ValidPieceIndex) -> u32 {
        if index.0 == self.last_piece_id {
            return self.last_piece_length.div_ceil(CHUNK_SIZE);
        }
        self.chunks_per_piece
    }
    pub const fn chunk_offset_in_piece(
        &self,
        piece_index: ValidPieceIndex,
        chunk_index: u32,
    ) -> Option<u32> {
        if chunk_index >= self.chunks_per_piece(piece_index) {
            return None;
        }
        Some(chunk_index * CHUNK_SIZE)
    }
    pub fn chunk_size(&self, piece_index: ValidPieceIndex, chunk_index: u32) -> Option<u32> {
        let piece_length = self.piece_length(piece_index);
        let last_chunk_id = piece_length.div_ceil(CHUNK_SIZE) - 1;
        if chunk_index < last_chunk_id {
            return Some(CHUNK_SIZE);
        }
        if chunk_index == last_chunk_id {
            return Some(last_element_size(piece_length, CHUNK_SIZE));
        }
        None
    }

    // How many bytes out of the given piece are present in the given file (by offset and len).
    pub fn size_of_piece_in_file(&self, piece_id: u32, file_offset: u64, file_len: u64) -> u64 {
        let piece_offset = piece_id as u64 * self.default_piece_length() as u64;
        let piece_end = piece_offset + self.default_piece_length() as u64;

        let file_end = file_offset + file_len;

        let offset = file_offset.max(piece_offset);
        let end = file_end.min(piece_end);

        end.saturating_sub(offset)
    }

    pub fn compute_current_piece(
        self: &Lengths,
        file_pos: u64,
        file_torrent_abs_offset: u64,
    ) -> Option<CurrentPiece> {
        let dpl = self.default_piece_length();

        let abs_pos = file_torrent_abs_offset + file_pos;
        let piece_id = abs_pos / dpl as u64;
        let piece_id: u32 = piece_id.try_into().ok()?;

        let piece_id = self.validate_piece_index(piece_id)?;
        let piece_len = self.piece_length(piece_id);
        let piece_offset = (abs_pos / dpl as u64).try_into().ok()?;
        Some(CurrentPiece {
            id: piece_id,
            piece_offset,
            piece_remaining: (piece_len as u64 - (abs_pos % dpl as u64))
                .try_into()
                .ok()?,
        })
    }
}

pub struct CurrentPiece {
    pub id: ValidPieceIndex,
    pub piece_remaining: u32,
    pub piece_offset: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_lengths() -> Lengths {
        Lengths::new(1174243328, 262144).unwrap()
    }

    #[test]
    fn test_total_pieces() {
        let l = make_lengths();
        assert_eq!(l.total_pieces(), 4480);
    }

    #[test]
    fn test_total_pieces_2() {
        let l = Lengths::new(4148166656, 2097152).unwrap();
        assert_eq!(l.total_pieces(), 1978);
    }

    #[test]
    fn test_piece_length() {
        let l = make_lengths();
        let p = l.validate_piece_index(4479).unwrap();

        assert_eq!(l.piece_length(l.validate_piece_index(0).unwrap()), 262144);
        assert_eq!(l.piece_length(p), 100352);
    }

    #[test]
    fn test_chunks_in_piece() {
        let l = make_lengths();
        let p = l.validate_piece_index(4479).unwrap();

        assert_eq!(l.chunks_per_piece(l.validate_piece_index(0).unwrap()), 16);
        assert_eq!(l.chunks_per_piece(p), 7);
    }

    #[test]
    fn test_chunk_size() {
        let l = make_lengths();
        let p = l.validate_piece_index(4479).unwrap();

        assert_eq!(l.chunk_size(p, 0), Some(16384));
        assert_eq!(l.chunk_size(p, 6), Some(2048));
    }

    #[test]
    fn test_chunk_infos() {
        let l = make_lengths();
        let p = l.validate_piece_index(4479).unwrap();

        let mut it = l.iter_chunk_infos(p);
        let first = it.next().unwrap();
        let last = it.last().unwrap();

        assert_eq!(
            first,
            ChunkInfo {
                piece_index: p,
                chunk_index: 0,
                absolute_index: 71664,
                size: 16384,
                offset: 0,
            }
        );

        assert_eq!(
            last,
            ChunkInfo {
                piece_index: p,
                chunk_index: 6,
                absolute_index: 71670,
                size: 2048,
                offset: 98304,
            }
        );
    }

    #[test]
    fn test_lengths_extensive() {
        for (
            total_is_divisible_no_remainder,
            piece_is_chunk_multiple,
            more_than_one_piece,
            more_than_one_chunk_per_piece,
        ) in [
            (true, true, true, true),
            (true, true, true, false),
            (true, true, false, true),
            (true, true, false, false),
            (true, false, true, true),
            (true, false, true, false),
            (true, false, false, true),
            (true, false, false, false),
            (false, true, true, true),
            (false, true, true, false),
            (false, true, false, true),
            (false, true, false, false),
            (false, false, true, true),
            (false, false, true, false),
            (false, false, false, true),
            (false, false, false, false),
        ] {
            let a = total_is_divisible_no_remainder;
            let b = piece_is_chunk_multiple;
            let c = more_than_one_piece;
            let d = more_than_one_chunk_per_piece;

            let check = |l: Lengths| -> Lengths {
                if a {
                    assert_eq!(l.total_length() % l.default_piece_length() as u64, 0);
                } else {
                    assert!(
                        !l.total_length()
                            .is_multiple_of(l.default_piece_length() as u64)
                    );
                }
                if b {
                    assert_eq!(l.default_piece_length() % CHUNK_SIZE, 0)
                } else {
                    assert!(!l.default_piece_length().is_multiple_of(CHUNK_SIZE))
                }
                if c {
                    assert!(l.total_length().div_ceil(l.default_piece_length() as u64) > 1);
                } else {
                    assert_eq!(
                        l.total_length().div_ceil(l.default_piece_length() as u64),
                        1
                    );
                }
                if d {
                    assert!(l.default_piece_length().div_ceil(CHUNK_SIZE) > 1);
                } else {
                    assert_eq!(l.default_piece_length().div_ceil(CHUNK_SIZE), 1);
                }
                l
            };

            macro_rules! i {
                ($n:tt) => {
                    ValidPieceIndex($n)
                };
            }

            match (a, b, c, d) {
                // (true, true, ___)
                (true, true, true, true) => {
                    let l = check(Lengths::new(65536, 32768).unwrap());
                    assert_eq!(l.total_pieces(), 2);
                    assert_eq!(l.total_chunks(), 4);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 2);
                    assert_eq!(l.chunk_size(i!(1), 0), Some(CHUNK_SIZE));
                    assert_eq!(l.chunk_size(i!(1), 1), Some(CHUNK_SIZE));
                    assert_eq!(l.chunk_size(i!(1), 2), None);
                }
                (true, true, true, false) => {
                    let l = check(Lengths::new(32768, 16384).unwrap());
                    assert_eq!(l.total_pieces(), 2);
                    assert_eq!(l.total_chunks(), 2);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 1);
                    assert_eq!(l.chunk_size(i!(1), 0), Some(CHUNK_SIZE));
                    assert_eq!(l.chunk_size(i!(1), 1), None);
                }
                (true, true, false, true) => {
                    let l = check(Lengths::new(32768, 32768).unwrap());
                    dbg!(l.total_length().div_ceil(l.default_piece_length() as u64));
                    assert_eq!(l.total_pieces(), 1);
                    assert_eq!(l.total_chunks(), 2);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 2);
                    assert_eq!(l.chunk_size(i!(0), 0), Some(CHUNK_SIZE));
                    assert_eq!(l.chunk_size(i!(0), 1), Some(CHUNK_SIZE));
                    assert_eq!(l.chunk_size(i!(0), 2), None);
                }
                (true, true, false, false) => {
                    let l = check(Lengths::new(16384, 16384).unwrap());
                    assert_eq!(l.total_pieces(), 1);
                    assert_eq!(l.total_chunks(), 1);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 1);
                    assert_eq!(l.chunk_size(i!(0), 0), Some(CHUNK_SIZE));
                    assert_eq!(l.chunk_size(i!(0), 1), None);
                }

                // (true, false, ___)
                (true, false, true, true) => {
                    let l = check(Lengths::new(40000, 20000).unwrap());
                    assert_eq!(l.total_pieces(), 2);
                    assert_eq!(l.total_chunks(), 4);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 2);
                    assert_eq!(l.chunk_size(i!(1), 0), Some(CHUNK_SIZE));
                    assert_eq!(l.chunk_size(i!(1), 1), Some(20000 - CHUNK_SIZE));
                    assert_eq!(l.chunk_size(i!(1), 2), None);
                }
                (true, false, true, false) => {
                    let l = check(Lengths::new(20000, 10000).unwrap());
                    assert_eq!(l.total_pieces(), 2);
                    assert_eq!(l.total_chunks(), 2);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 1);
                    assert_eq!(l.chunk_size(i!(1), 0), Some(10000));
                    assert_eq!(l.chunk_size(i!(1), 1), None);
                }
                (true, false, false, true) => {
                    let l = check(Lengths::new(20000, 20000).unwrap());
                    assert_eq!(l.total_pieces(), 1);
                    assert_eq!(l.total_chunks(), 2);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 2);
                    assert_eq!(l.chunk_size(i!(0), 0), Some(CHUNK_SIZE));
                    assert_eq!(l.chunk_size(i!(0), 1), Some(20000 - CHUNK_SIZE));
                    assert_eq!(l.chunk_size(i!(0), 2), None);
                }
                (true, false, false, false) => {
                    let l = check(Lengths::new(10000, 10000).unwrap());
                    assert_eq!(l.total_pieces(), 1);
                    assert_eq!(l.total_chunks(), 1);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 1);
                    assert_eq!(l.chunk_size(i!(0), 0), Some(10000));
                    assert_eq!(l.chunk_size(i!(0), 1), None);
                }

                // (false, true, ___)
                (false, true, true, true) => {
                    let l = check(Lengths::new(35000, 32768).unwrap());
                    assert_eq!(l.total_pieces(), 2);
                    assert_eq!(l.total_chunks(), 3);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 1);
                    assert_eq!(l.chunk_size(i!(1), 0), Some(35000 - 32768));
                    assert_eq!(l.chunk_size(i!(1), 1), None);
                }
                (false, true, true, false) => {
                    let l = check(Lengths::new(20000, 16384).unwrap());
                    assert_eq!(l.total_pieces(), 2);
                    assert_eq!(l.total_chunks(), 2);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 1);
                    assert_eq!(l.chunk_size(i!(1), 0), Some(20000 - 16384));
                    assert_eq!(l.chunk_size(i!(1), 1), None);
                }
                (false, true, false, true) => {
                    let l = check(Lengths::new(20000, 32768).unwrap());
                    assert_eq!(l.total_pieces(), 1);
                    assert_eq!(l.total_chunks(), 2);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 2);
                    assert_eq!(l.chunk_size(i!(0), 0), Some(CHUNK_SIZE));
                    assert_eq!(l.chunk_size(i!(0), 1), Some(20000 - CHUNK_SIZE));
                    assert_eq!(l.chunk_size(i!(0), 2), None);
                }
                (false, true, false, false) => {
                    let l = check(Lengths::new(15000, 16384).unwrap());
                    assert_eq!(l.total_pieces(), 1);
                    assert_eq!(l.total_chunks(), 1);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 1);
                    assert_eq!(l.chunk_size(i!(0), 0), Some(15000));
                    assert_eq!(l.chunk_size(i!(0), 1), None);
                }

                // (false, false, ___)
                (false, false, true, true) => {
                    let l = check(Lengths::new(21000, 20000).unwrap());
                    assert_eq!(l.total_pieces(), 2);
                    assert_eq!(l.total_chunks(), 3);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 1);
                    assert_eq!(l.chunk_size(i!(0), 0), Some(CHUNK_SIZE));
                    assert_eq!(l.chunk_size(i!(0), 1), Some(20000 - CHUNK_SIZE));
                    assert_eq!(l.chunk_size(i!(0), 2), None);
                    assert_eq!(l.chunk_size(i!(1), 0), Some(1000));
                    assert_eq!(l.chunk_size(i!(1), 1), None);
                }
                (false, false, true, false) => {
                    let l = check(Lengths::new(21000, 10000).unwrap());
                    assert_eq!(l.total_pieces(), 3);
                    assert_eq!(l.total_chunks(), 3);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 1);
                    assert_eq!(l.chunk_size(i!(1), 0), Some(10000));
                    assert_eq!(l.chunk_size(i!(1), 1), None);
                    assert_eq!(l.chunk_size(i!(2), 0), Some(1000));
                    assert_eq!(l.chunk_size(i!(2), 1), None);
                }
                (false, false, false, true) => {
                    let l = check(Lengths::new(11000, 20000).unwrap());
                    assert_eq!(l.total_pieces(), 1);
                    assert_eq!(l.total_chunks(), 1);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 1);
                    assert_eq!(l.chunk_size(i!(0), 0), Some(11000));
                    assert_eq!(l.chunk_size(i!(0), 1), None);
                }
                (false, false, false, false) => {
                    let l = check(Lengths::new(9000, 10000).unwrap());
                    assert_eq!(l.total_pieces(), 1);
                    assert_eq!(l.total_chunks(), 1);
                    assert_eq!(l.chunks_per_piece(l.last_piece_id()), 1);
                    assert_eq!(l.chunk_size(i!(0), 0), Some(9000));
                    assert_eq!(l.chunk_size(i!(0), 1), None);
                }
            }
        }

        // A few more examples with longer values and weird inputs.

        let l = Lengths::new(1_638_411, 163_841).unwrap();
        assert_eq!(l.default_chunks_per_piece(), 11);
        assert_eq!(l.total_pieces(), 11);
        assert_eq!(l.total_chunks(), 111);
        assert_eq!(l.piece_bitfield_bytes(), 2);
        assert_eq!(l.chunk_bitfield_bytes(), 14);

        assert_eq!(l.chunks_per_piece(l.last_piece_id()), 1);
    }

    #[test]
    fn test_iter_pieces_within() {
        // Macro to preserve line numbers
        macro_rules! check {
            ($l:expr, $offset:expr, $len:expr, $expected:expr) => {
                let e: &[u32] = $expected;
                println!("case: offset={}, len={}, expected={:?}", $offset, $len, e);
                assert_eq!(
                    &$l.iter_pieces_within_offset($offset, $len)
                        .collect::<Vec<_>>()[..],
                    $expected
                );
            };
        }

        let l = Lengths::new(21, 10).unwrap();
        check!(&l, 0, 5, &[0]);
        check!(&l, 0, 10, &[0]);
        check!(&l, 0, 11, &[0, 1]);
        check!(&l, 0, 0, &[]);
        check!(&l, 10, 0, &[]);
        check!(&l, 10, 1, &[1]);
        check!(&l, 10, 10, &[1]);
        check!(&l, 10, 11, &[1, 2]);

        check!(&l, 5, 5, &[0]);
        check!(&l, 5, 6, &[0, 1]);
        check!(&l, 5, 15, &[0, 1]);
        check!(&l, 5, 16, &[0, 1, 2]);

        check!(&l, 20, 1, &[2]);
        check!(&l, 20, 2, &[2]);
        check!(&l, 20, 1000, &[2]);
        check!(&l, 21, 0, &[]);
        check!(&l, 21, 1, &[]);
        check!(&l, 22, 0, &[]);
        check!(&l, 22, 1, &[]);
    }

    #[test]
    fn test_size_of_piece_in_file() {
        let l = Lengths::new(10, 5).unwrap();

        assert_eq!(l.size_of_piece_in_file(0, 0, 10), 5);
        assert_eq!(l.size_of_piece_in_file(0, 1, 10), 4);
        assert_eq!(l.size_of_piece_in_file(0, 5, 10), 0);
        assert_eq!(l.size_of_piece_in_file(0, 6, 10), 0);

        assert_eq!(l.size_of_piece_in_file(0, 0, 0), 0);
        assert_eq!(l.size_of_piece_in_file(0, 1, 0), 0);
        assert_eq!(l.size_of_piece_in_file(0, 5, 0), 0);
        assert_eq!(l.size_of_piece_in_file(0, 6, 0), 0);

        assert_eq!(l.size_of_piece_in_file(1, 0, 10), 5);
        assert_eq!(l.size_of_piece_in_file(1, 4, 10), 5);
        assert_eq!(l.size_of_piece_in_file(1, 5, 10), 5);
        assert_eq!(l.size_of_piece_in_file(1, 6, 10), 4);
        assert_eq!(l.size_of_piece_in_file(1, 9, 10), 1);
        assert_eq!(l.size_of_piece_in_file(1, 10, 10), 0);

        // garbage data
        assert_eq!(l.size_of_piece_in_file(2, 0, 10), 0);
        assert_eq!(l.size_of_piece_in_file(3, 0, 10), 0);
        assert_eq!(l.size_of_piece_in_file(0, 10, 0), 0);
        assert_eq!(l.size_of_piece_in_file(0, 10, 5), 0);
    }

    fn upload_lengths() -> Lengths {
        // 3 pieces of 32 KiB, the last one is short (32768 - 1000 = 31768 bytes).
        Lengths::new(3 * 32768 - 1000, 32768).unwrap()
    }

    #[test]
    fn upload_range_accepts_aligned_and_unaligned_ranges() {
        let l = upload_lengths();
        let range = l.upload_range(0, 0, 16384).unwrap();
        assert_eq!(range.piece_index.get(), 0);
        assert_eq!((range.offset, range.size), (0, 16384));
        assert_eq!(l.upload_range(0, 0, 8192).unwrap().size, 8192);
        let second_half = l.upload_range(0, 8192, 8192).unwrap();
        assert_eq!((second_half.offset, second_half.size), (8192, 8192));
        let unaligned = l.upload_range(1, 12345, 777).unwrap();
        assert_eq!((unaligned.offset, unaligned.size), (12345, 777));
        assert_eq!(l.upload_range_absolute_offset(&unaligned), 32768 + 12345);
        assert_eq!(l.upload_range(0, 1, 1).unwrap().size, 1);
    }

    #[test]
    fn upload_range_matches_chunk_grid_for_aligned_chunks() {
        let l = upload_lengths();
        for piece in 0..l.total_pieces() {
            let piece = l.validate_piece_index(piece).unwrap();
            for chunk in l.iter_chunk_infos(piece) {
                assert_eq!(
                    l.upload_range(piece.get(), chunk.offset, chunk.size),
                    Ok(UploadRange::from(chunk))
                );
            }
        }
    }

    #[test]
    fn upload_range_first_and_last_piece_boundaries() {
        let l = upload_lengths();
        // End of the first (full) piece.
        assert!(l.upload_range(0, 32768 - 1, 1).is_ok());
        assert!(l.upload_range(0, 16384, 16384).is_ok());
        assert_eq!(
            l.upload_range(0, 32768 - 1, 2),
            Err(UploadRangeError::OutsidePiece)
        );
        assert_eq!(
            l.upload_range(0, 32768, 1),
            Err(UploadRangeError::OutsidePiece)
        );
        // Short last piece: 31768 bytes.
        assert!(l.upload_range(2, 16384, 15384).is_ok());
        assert!(l.upload_range(2, 31767, 1).is_ok());
        assert!(l.upload_range(2, 31000, 768).is_ok());
        assert_eq!(
            l.upload_range(2, 31000, 769),
            Err(UploadRangeError::OutsidePiece)
        );
        assert_eq!(
            l.upload_range(2, 16384, 16384),
            Err(UploadRangeError::OutsidePiece)
        );
        assert_eq!(
            l.upload_range(2, 31768, 1),
            Err(UploadRangeError::OutsidePiece)
        );
    }

    #[test]
    fn upload_range_rejects_bad_lengths_and_indices() {
        let l = upload_lengths();
        assert_eq!(l.upload_range(0, 0, 0), Err(UploadRangeError::ZeroLength));
        assert_eq!(
            l.upload_range(0, 0, 16385),
            Err(UploadRangeError::TooLarge(16385))
        );
        assert_eq!(
            l.upload_range(0, 0, u32::MAX),
            Err(UploadRangeError::TooLarge(u32::MAX))
        );
        assert_eq!(
            l.upload_range(3, 0, 1),
            Err(UploadRangeError::InvalidPiece(3))
        );
        assert_eq!(
            l.upload_range(u32::MAX, 0, 1),
            Err(UploadRangeError::InvalidPiece(u32::MAX))
        );
    }

    #[test]
    fn upload_range_does_not_overflow() {
        let l = upload_lengths();
        assert_eq!(
            l.upload_range(0, u32::MAX, 1),
            Err(UploadRangeError::OutsidePiece)
        );
        assert_eq!(
            l.upload_range(0, u32::MAX, 16384),
            Err(UploadRangeError::OutsidePiece)
        );
        assert_eq!(
            l.upload_range(0, u32::MAX - 100, 200),
            Err(UploadRangeError::OutsidePiece)
        );
    }

    #[test]
    fn chunk_info_from_received_data_stays_strict() {
        let l = upload_lengths();
        let piece = l.validate_piece_index(0).unwrap();
        assert!(l.chunk_info_from_received_data(piece, 0, 16384).is_some());
        assert!(l.chunk_info_from_received_data(piece, 0, 8192).is_none());
        assert!(l.chunk_info_from_received_data(piece, 8192, 8192).is_none());
        assert!(l.chunk_info_from_received_data(piece, 1, 16384).is_none());
    }

    // Hostile or broken sizes: an error each, never a panic and never a wrapped-around value.

    #[test]
    fn a_piece_length_of_zero_is_an_error() {
        assert!(matches!(
            Lengths::new(1, 0),
            Err(Error::BadTorrentZeroPieceLength)
        ));
        // Whatever else is wrong with the torrent, the piece length is what is reported.
        assert!(matches!(
            Lengths::new(0, 0),
            Err(Error::BadTorrentZeroPieceLength)
        ));
    }

    #[test]
    fn a_torrent_without_data_is_an_error() {
        assert!(matches!(
            Lengths::new(0, 16384),
            Err(Error::BadTorrentZeroLength)
        ));
    }

    #[test]
    fn the_piece_length_is_capped_at_one_gibibyte() {
        assert_eq!(MAX_PIECE_LENGTH, 1 << 30);
        for piece_length in [1, 3, 16383, 16384, 20000, (1 << 30) - 1, 1 << 30] {
            let l = Lengths::new(1, piece_length).unwrap();
            assert_eq!(l.default_piece_length(), piece_length);
            assert_eq!(l.total_pieces(), 1);
        }
        for piece_length in [(1 << 30) + 1, 3 << 29, u32::MAX] {
            match Lengths::new(1, piece_length) {
                Err(Error::BadTorrentPieceLengthTooLarge {
                    piece_length: got,
                    max,
                }) => {
                    assert_eq!(got, piece_length as u64);
                    assert_eq!(max, 1 << 30);
                }
                other => panic!("{piece_length}: {other:?}"),
            }
        }
    }

    #[test]
    fn the_error_messages_say_what_is_wrong() {
        let msg = |e: Error| e.to_string();
        assert_eq!(
            msg(Lengths::new(1, 0).unwrap_err()),
            "torrent has a piece length of 0"
        );
        assert_eq!(
            msg(Lengths::new(1, u32::MAX).unwrap_err()),
            "torrent piece length 4294967295 is larger than the 1073741824 bytes supported"
        );
        assert_eq!(
            msg(Lengths::new(1 << 33, 1).unwrap_err()),
            "torrent of 8589934592 bytes with 1 byte pieces has more than 4294967295 pieces"
        );
    }

    #[test]
    fn the_number_of_pieces_fits_a_u32() {
        // The most pieces there can be: the last piece id is u32::MAX - 1.
        let l = Lengths::new(u32::MAX as u64, 1).unwrap();
        assert_eq!(l.total_pieces(), u32::MAX);
        assert_eq!(l.last_piece_id().get(), u32::MAX - 1);
        assert_eq!(l.total_chunks(), u32::MAX);
        assert_eq!(l.piece_length(l.last_piece_id()), 1);
        // One more used to wrap `total_pieces` around to 0 and underflow `last_piece_id`.
        for total_length in [u32::MAX as u64 + 1, u32::MAX as u64 + 5, 1 << 40, u64::MAX] {
            assert!(
                matches!(
                    Lengths::new(total_length, 1),
                    Err(Error::BadTorrentTooManyPieces { .. })
                ),
                "{total_length}"
            );
        }
    }

    #[test]
    fn the_number_of_chunks_fits_a_u32() {
        // Two chunks per piece: (2^31 - 1) full pieces and a last piece of one byte have
        // exactly u32::MAX chunks, a last piece with a second chunk has one too many.
        let full_pieces = (1u64 << 31) - 1;
        let l = Lengths::new(full_pieces * 32768 + 1, 32768).unwrap();
        assert_eq!(l.total_chunks(), u32::MAX);
        let last = l.iter_chunk_infos(l.last_piece_id()).last().unwrap();
        assert_eq!(last.absolute_index, u32::MAX - 1);
        assert_eq!(last.size, 1);
        let err = Lengths::new(full_pieces * 32768 + 16385, 32768).unwrap_err();
        assert!(
            matches!(err, Error::BadTorrentTooManyChunks { .. }),
            "{err:?}"
        );

        // With the biggest pieces: 65535 full ones and a byte fit, 65536 full ones don't.
        let l = Lengths::new(65535 * (1 << 30) + 1, 1 << 30).unwrap();
        assert_eq!(l.total_pieces(), 65536);
        assert_eq!(l.total_chunks(), 65535 * 65536 + 1);
        assert!(matches!(
            Lengths::new(65536 * (1 << 30), 1 << 30),
            Err(Error::BadTorrentTooManyChunks { .. })
        ));
    }

    #[test]
    fn the_piece_range_of_a_file_does_not_overflow() {
        let l = Lengths::new(3 * 16384, 16384).unwrap();
        assert_eq!(l.iter_pieces_within_offset(16384, u64::MAX), 1..3);
        assert_eq!(l.iter_pieces_within_offset(u64::MAX, u64::MAX), 3..3);
        assert_eq!(l.iter_pieces_within_offset(0, u64::MAX), 0..3);
    }
}
