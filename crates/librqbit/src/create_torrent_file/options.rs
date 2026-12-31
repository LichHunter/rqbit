use librqbit_core::info_hash::TorrentVersion;
use librqbit_core::torrent_metainfo_v2::{MAX_PIECE_LENGTH, MIN_PIECE_LENGTH};

/// Options for creating a torrent.
///
/// All BEP 47 options are off by default, so the produced torrent (and its info hash) is the
/// same as without BEP 47 support.
#[derive(Debug, Clone, Default)]
pub struct CreateTorrentOptions<'a> {
    pub name: Option<&'a str>,
    pub trackers: Vec<String>,
    /// The piece length in bytes, chosen from the size of the data when `None`. It must be
    /// between 1 byte and 1 GiB for a `V1` torrent, and a power of two between 16 KiB and
    /// 1 GiB for `V2` and `Hybrid` ([`CreateTorrentError::InvalidPieceLength`] otherwise).
    pub piece_length: Option<u32>,

    /// BEP 47 padding files: in multi-file torrents, insert a padding file (`attr` = `p`,
    /// `path` = `.pad/<len>`) after every file that doesn't end on a piece boundary, so that the
    /// next file starts piece-aligned. The last file is never padded, nor are files followed
    /// only by zero-length entries, and single-file torrents never get padding.
    pub pad_files: bool,

    /// BEP 47 `attr` flags derived from the filesystem: `x` for files with any execute
    /// permission bit set (Unix only) and `h` for files whose name starts with a `.`.
    /// Only the file name is looked at for `h`, not parent directories.
    pub file_attributes: bool,

    /// BEP 47 `sha1` hint: store the SHA-1 of the contents of every regular file (without any
    /// padding).
    pub file_sha1: bool,

    /// BEP 47 symlinks. Symlinks found inside the directory being shared are added to the torrent
    /// (`attr` = `l`, `length` = 0, `symlink path` = target relative to the torrent root), provided
    /// that their fully resolved target is a regular file or directory located inside that
    /// directory. Symlinks pointing outside of it, to something else, or that are broken or
    /// cyclic are skipped with a warning. Symlinks never occupy piece space. When off, all
    /// symlinks are skipped silently.
    pub include_symlinks: bool,

    /// Which protocol version(s) the torrent is for. Default: [`TorrentVersion::V1`], whose
    /// output is the same as without BEP 52 support.
    ///
    /// - `V2` (BEP 52): `meta version` 2, a `file tree` with a `pieces root` per file and the
    ///   `piece layers` of files longer than a piece. Files are in tree order (sorted path
    ///   bytes). No padding files, `pad_files` and `file_sha1` have no effect.
    /// - `Hybrid`: both halves in one info dict, from one pass over the data. The v1 half has
    ///   BEP 47 padding files after every file with data that doesn't end on a piece boundary
    ///   and is followed by more data (like `pad_files`, which is implied), so that it has the
    ///   piece alignment of v2. There is no padding after the last file. Files are in tree
    ///   order in both halves.
    ///
    /// For `V2` and `Hybrid` the piece length must be a power of two between 16 KiB and 1 GiB.
    pub version: TorrentVersion,
}

/// What is wrong with the options of a torrent to create.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum CreateTorrentError {
    #[error(
        "invalid piece length {0} for a {1} torrent: it must be {rule}",
        rule = piece_length_rule(*.1)
    )]
    InvalidPieceLength(u32, TorrentVersion),
}

fn piece_length_rule(version: TorrentVersion) -> &'static str {
    return match version {
        TorrentVersion::V1 => "between 1 byte and 1 GiB",
        _ => "a power of two between 16 KiB and 1 GiB",
    };
}

pub(super) fn check_piece_length(
    piece_length: u32,
    version: TorrentVersion,
) -> Result<(), CreateTorrentError> {
    let len = piece_length as u64;
    if version == TorrentVersion::V1 {
        // Not a power of two necessarily (BEP 3), but what loading a torrent accepts: a piece
        // length of 0 never fills a piece, and a longer one can't be loaded back.
        if len == 0 || len > MAX_PIECE_LENGTH {
            return Err(CreateTorrentError::InvalidPieceLength(
                piece_length,
                version,
            ));
        }
        return Ok(());
    }
    if !len.is_power_of_two() || !(MIN_PIECE_LENGTH..=MAX_PIECE_LENGTH).contains(&len) {
        return Err(CreateTorrentError::InvalidPieceLength(
            piece_length,
            version,
        ));
    }
    return Ok(());
}
