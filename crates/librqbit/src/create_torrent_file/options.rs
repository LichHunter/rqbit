use librqbit_core::info_hash::TorrentVersion;
use librqbit_core::torrent_metainfo_v2::{MAX_PIECE_LENGTH, MIN_PIECE_LENGTH};

pub use super::web_seeds::WebSeedRule;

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

    /// BEP 19 web seeds: HTTP servers that hold the files of the torrent. They are written to
    /// the `url-list` of the `.torrent` (a byte string for one URL, a list for several), which
    /// is outside of the info dict, so they do not change the info hash and work for V1, V2
    /// and Hybrid torrents alike. Default: none.
    ///
    /// The rules are the ones a downloader applies to the entries of a `url-list`: `http` or
    /// `https`, a host, no user name or password, at most 2048 bytes. The fragment is dropped
    /// and a URL given twice is written once, and at most
    /// [`MAX_WEB_SEEDS`](librqbit_core::torrent_metainfo::MAX_WEB_SEEDS) different URLs are
    /// allowed. Anything else is a [`CreateTorrentError`] that names the URL, not a URL that is
    /// quietly left out. See [`CreateTorrentOptions::web_seed_urls`].
    ///
    /// For a single-file torrent a URL ending in `/` gets the torrent name appended, and any
    /// other is the file itself. For a torrent with a folder the URL is the folder that holds
    /// the torrent's name folder: the file `a/b` of the torrent `t` is at `<URL>/t/a/b`.
    pub web_seeds: Vec<String>,
}

impl CreateTorrentOptions<'_> {
    /// The web seeds that [`create_torrent`](crate::create_torrent) writes for
    /// [`web_seeds`](Self::web_seeds), as URLs: checked, without their fragment, each once, in
    /// the order given.
    ///
    /// Use it to reject a bad URL before anything is done for the torrent.
    pub fn web_seed_urls(&self) -> Result<Vec<String>, CreateTorrentError> {
        Ok(super::web_seeds::checked_web_seeds(&self.web_seeds)?
            .into_iter()
            .map(String::from)
            .collect())
    }
}

/// What is wrong with the options of a torrent to create.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum CreateTorrentError {
    #[error(
        "invalid piece length {0} for a {1} torrent: it must be {rule}",
        rule = piece_length_rule(*.1)
    )]
    InvalidPieceLength(u32, TorrentVersion),
    /// A web seed that no downloader would use.
    #[error("invalid web seed {}: {rule}", super::web_seeds::shown(.url))]
    InvalidWebSeed { url: String, rule: WebSeedRule },
    #[error("too many web seeds: {count} different URLs, at most {max} are allowed")]
    TooManyWebSeeds { count: usize, max: usize },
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
