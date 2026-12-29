# libtorrent BEP 52 test torrents

Copied unchanged from libtorrent `RC_2_0`, `test/test_torrents/`
(<https://github.com/arvidn/libtorrent>), under the BSD 3-clause license in
`LICENSE.libtorrent`. They are an independent conformance corpus for rqbit's
v2/hybrid metainfo parsing.

Expected results, taken from libtorrent's `test/test_torrent_info.cpp`:

## Must load

| File | Expectation |
| --- | --- |
| `v2.torrent` | hybrid; 1 file `test64K`, 65536 bytes, pieces root `60aae9c7b428f87e0713e88229e18f0adf12cd7b22a0dd8a92bb2485eb7af242`; v2 hash `597b180c1a170a585dfc5e85d834d69013ceda174b8f357d5bb1a0ca509faf0a` |
| `v2_multipiece_file.torrent` | hybrid; 1 file `test1MB`, 1048576 bytes, root `515ea9181744b817744ded9d2e8e9dc6a8450c0b0c52e24b5077f302ffbd9008`; v2 hash `108ac2c3718ce722e6896edc56c4afa98f1d711ecaace7aad74fca418ebd03de` |
| `v2_only.torrent` | v2 only; 1 file `test1MB`, 1048576 bytes, same root; v2 hash `95e04d0c4bad94ab206efa884666fd89777dbe4f7bd9945af1829037a85c6192` |
| `v2_invalid_filename.torrent` | loads; 1 file, sanitized name (libtorrent: `_estMB`) |
| `v2_invalid_filename2.torrent` | loads; 3 files, sanitized (libtorrent: `test/_`, `test/_.1`, `test/stress_test2`) |
| `v2_multiple_files.torrent` | v2; 5 files; piece layers verified |
| `v2_symlinks.torrent` | more than 3 files; files 0, 1 and 2 are symlinks to `SDL2.framework/Versions/Current/{Headers,Resources,SDL2}` |
| `v2_hybrid.torrent` | hybrid |
| `empty-files-1..5.torrent` | hybrid |
| `v2_no_piece_layers.torrent` | v2 only; no `piece layers` is accepted, like a magnet link |
| `v2_incomplete_piece_layer.torrent` | v2 only; some files missing a piece layer is accepted |
| `v2_identical_files.torrent` | loads |

## Must be rejected

| File | libtorrent error |
| --- | --- |
| `v2_mismatching_metadata.torrent` | inconsistent files (hybrid v1/v2 disagree) |
| `v2_no_power2_piece.torrent` | invalid piece length |
| `v2_invalid_file.torrent` | parse failed |
| `v2_deep_recursion.torrent` | bdecode depth exceeded |
| `v2_non_multiple_piece_layer.torrent` | invalid piece layer |
| `v2_piece_layer_invalid_file_hash.torrent` | invalid piece layer |
| `v2_invalid_piece_layer.torrent` | invalid piece layer |
| `v2_invalid_piece_layer_root.torrent` | invalid piece layer |
| `v2_unknown_piece_layer_entry.torrent` | invalid piece layer |
| `v2_invalid_piece_layer_size.torrent` | invalid piece layer |
| `v2_same_root_single_piece.torrent` | inconsistent file roots |
| `v2_same_root_multi_piece.torrent` | inconsistent file roots |
| `v2_bad_file_alignment.torrent` | inconsistent files |
| `v2_unordered_files.torrent` | invalid bencoding (unsorted keys) |
| `v2_overlong_integer.torrent` | invalid bencoding |
| `v2_missing_file_root_invalid_symlink.torrent` | missing pieces root |
| `v2_large_file.torrent` | invalid length |
| `v2_large_offset.torrent` | too many pieces |
| `v2_piece_size.torrent` | invalid piece length |
| `v2_invalid_pad_file.torrent` | invalid pad file |
| `v2_zero_root.torrent` | missing pieces root |
| `v2_zero_root_small.torrent` | missing pieces root |
| `v2_empty_filename.torrent` | parse failed |

## Not listed by libtorrent's test, decided by rqbit

| File | rqbit | Why |
| --- | --- | --- |
| `v2_empty_file.torrent` | loads (hybrid) | A hybrid with an empty file between two big ones. Empty files have no `pieces root` and take no piece space, so the v1 and v2 halves agree. |
| `v2_hybrid-missing-tailpad.torrent` | loads (hybrid) | Same files as `v2_hybrid.torrent`, without the padding file after the last file. A tail pad adds nothing, since v2 doesn't pad the last file. If one is there it must end on a piece boundary. |
| `v2_invalid_root_hash.torrent` | rejected, `PieceLayerRootMismatch` | The 89 hashes of the piece layer don't hash up to the declared `pieces root` (checked against a naive merkle computation in the tests, and the merkle code against the reference creator). |

## How rqbit judges the corpus

`librqbit_core::torrent_metainfo_v2` loads or rejects every file here, and its tests assert the
outcome of each one (`corpus_outcomes`, plus detail tests). A file that is added to this folder
fails `corpus_table_covers_the_directory` until it has an expected outcome.

Where rqbit differs from the table above, or the table is vague:

- `v2_multiple_files.torrent`: libtorrent counts 5 files, which includes the 2 padding files of its
  file storage. rqbit has 3 files, a v2 `file tree` has no pads.
- `v2_invalid_filename.torrent`, `v2_invalid_filename2.torrent`: sanitized exactly like
  libtorrent: `_estMB`, and `_`, `_.1`, `stress_test2` (the raw names are kept for the hybrid
  comparison).
- `v2_empty_filename.torrent`: structurally broken, the `file tree` is never closed, so the
  top-level dictionary ends early with a stray `e` left over. rqbit rejects it as malformed, like
  libtorrent's "parse failed". An empty path component in a well-formed tree is rejected as
  `EmptyPathComponent` (unit test).
- `v2_deep_recursion.torrent`: rejected by the bencode depth limit (`Bencode(DepthExceeded)`)
  before anything is parsed recursively.
- `v2_large_file.torrent`: libtorrent's "invalid length". rqbit's own bound: a file whose
  piece-aligned span is 16 TiB or more (this one is 16 TiB less 16 KiB, rounded up to a 4 MiB
  piece) is `FileTooLarge`.
- `v2_large_offset.torrent`: "too many pieces", the 15 files add up to more than `i32::MAX`
  pieces (`TooManyPieces`).
- `v2_missing_file_root_invalid_symlink.torrent`: the first file in tree order has no root
  (`MissingPiecesRoot`). The symlink with data that follows would be `SymlinkWithData`.
- `v2_zero_root*.torrent`: libtorrent says "missing pieces root", rqbit tells an all-zero root
  (`ZeroPiecesRoot`) from an absent one (`MissingPiecesRoot`).
- `v2_same_root_*.torrent`: two files with the same root but different lengths
  (`SameRootDifferentLength`). Identical files (`v2_identical_files.torrent`) are fine.
- `v2_unordered_files.torrent`, `v2_overlong_integer.torrent`: `Bencode(UnsortedKeys)` and
  `Bencode(NonCanonicalInteger)`, from the strict check of the info dict.
- Several files end with a newline after the final `e`. That is tolerated for torrents that
  declare `meta version` 2 (other trailing data is not).
