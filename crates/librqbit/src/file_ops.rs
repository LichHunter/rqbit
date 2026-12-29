use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Context;
use buffers::ByteBuf;
use librqbit_core::{
    lengths::{ChunkInfo, UploadRange, ValidPieceIndex},
    merkle,
};
use peer_binary_protocol::{DoubleBufHelper, Piece};
use tracing::{debug, trace, warn};

use crate::{
    file_info::FileInfo,
    piece_verifier::{PieceHasher, VerifyError},
    storage::TorrentStorage,
    torrent_state::TorrentMetadata,
    type_aliases::{BF, FileInfos, PeerHandle},
};

pub fn update_hash_from_file(
    file_id: usize,
    file_info: &FileInfo,
    mut pos: u64,
    files: &dyn TorrentStorage,
    hash: &mut PieceHasher<'_>,
    buf: &mut [u8],
    mut bytes_to_read: usize,
) -> anyhow::Result<()> {
    let mut read = 0;
    while bytes_to_read > 0 {
        let chunk = std::cmp::min(buf.len(), bytes_to_read);
        if file_info.attrs.padding {
            buf[..chunk].fill(0);
        } else {
            files
                .pread_exact(file_id, pos, &mut buf[..chunk])
                .with_context(|| {
                    format!("failed reading chunk of size {chunk}, read so far {read}")
                })?;
        }
        bytes_to_read -= chunk;
        read += chunk;
        pos += chunk as u64;
        hash.update(&buf[..chunk]);
    }
    Ok(())
}

pub(crate) struct FileOps<'a> {
    metadata: &'a TorrentMetadata,
    files: &'a dyn TorrentStorage,
    file_infos: &'a FileInfos,
}

impl<'a> FileOps<'a> {
    pub fn new(metadata: &'a TorrentMetadata, files: &'a dyn TorrentStorage) -> Self {
        Self {
            metadata,
            files,
            file_infos: &metadata.file_infos,
        }
    }

    // Returns the bitvector with pieces we have.
    pub fn initial_check(&self, progress: &AtomicU64) -> anyhow::Result<BF> {
        let mut have_pieces =
            BF::from_boxed_slice(vec![0u8; self.metadata.lengths().piece_bitfield_bytes()].into());
        let mut piece_files = Vec::<usize>::new();

        #[derive(Debug)]
        struct CurrentFile<'a> {
            index: usize,
            fi: &'a FileInfo,
            processed_bytes: u64,
            is_broken: bool,
        }
        impl CurrentFile<'_> {
            fn remaining(&self) -> u64 {
                self.fi.len - self.processed_bytes
            }
            fn mark_processed_bytes(&mut self, bytes: u64) {
                self.processed_bytes += bytes
            }
        }
        let mut file_iterator = self
            .file_infos
            .iter()
            .enumerate()
            .map(|(idx, fi)| CurrentFile {
                index: idx,
                fi,
                processed_bytes: 0,
                is_broken: false,
            });

        let mut current_file = file_iterator.next().context("empty input file list")?;

        let mut read_buffer = vec![0u8; 65536];

        for piece_info in self.metadata.lengths().iter_piece_infos() {
            piece_files.clear();
            // A v2-only torrent can't check the pieces of a file whose piece layer is not known
            // yet: they count as missing (and are downloaded again once the layer is fetched).
            let mut computed_hash = match self
                .metadata
                .verifier
                .hasher(self.metadata.lengths(), piece_info.piece_index)
            {
                Ok(hasher) => Some(hasher),
                Err(VerifyError::NoLayerHash { .. }) => None,
                Err(error) => return Err(error.into()),
            };
            let mut piece_remaining = piece_info.len as usize;
            let mut some_files_broken = computed_hash.is_none();
            progress.fetch_add(piece_info.len as u64, Ordering::Relaxed);

            while piece_remaining > 0 {
                let mut to_read_in_file: usize =
                    std::cmp::min(current_file.remaining(), piece_remaining as u64).try_into()?;

                // Keep changing the current file to next until we find a file that has greater than 0 length.
                while to_read_in_file == 0 {
                    current_file = file_iterator.next().context("broken torrent metadata")?;

                    to_read_in_file =
                        std::cmp::min(current_file.remaining(), piece_remaining as u64)
                            .try_into()?;
                }

                piece_files.push(current_file.index);

                let pos = current_file.processed_bytes;
                piece_remaining -= to_read_in_file;
                current_file.mark_processed_bytes(to_read_in_file as u64);

                let Some(hasher) = computed_hash.as_mut().filter(|_| !current_file.is_broken)
                else {
                    // No need to read: the piece can't be verified without this file's bytes (or
                    // without its layer).
                    some_files_broken = true;
                    continue;
                };

                if let Err(err) = update_hash_from_file(
                    current_file.index,
                    current_file.fi,
                    pos,
                    self.files,
                    hasher,
                    &mut read_buffer,
                    to_read_in_file,
                ) {
                    debug!(
                        "error reading from file {} ({:?}) at {}: {:#}",
                        current_file.index, current_file.fi.relative_filename, pos, &err
                    );
                    current_file.is_broken = true;
                    some_files_broken = true;
                }
            }

            if some_files_broken {
                trace!(
                    "piece {} had errors, marking as needed",
                    piece_info.piece_index
                );
                continue;
            }

            let Some(computed_hash) = computed_hash else {
                continue;
            };
            if computed_hash
                .finish()
                .with_context(|| format!("error verifying piece {}", piece_info.piece_index))?
            {
                have_pieces.set(piece_info.piece_index.get() as usize, true);
            }
        }

        Ok(have_pieces)
    }

    pub fn check_piece(&self, piece_index: ValidPieceIndex) -> anyhow::Result<bool> {
        if cfg!(feature = "_disable_disk_write_net_benchmark") {
            return Ok(true);
        }

        let mut h = self
            .metadata
            .verifier
            .hasher(self.metadata.lengths(), piece_index)?;
        let piece_length = self.metadata.lengths().piece_length(piece_index);
        let mut absolute_offset = self.metadata.lengths().piece_offset(piece_index);
        let mut buf = vec![0u8; std::cmp::min(65536, piece_length as usize)];

        let mut piece_remaining_bytes = piece_length as usize;

        for (file_idx, fi) in self.file_infos.iter().enumerate() {
            let file_len = fi.len;
            if absolute_offset > file_len {
                absolute_offset -= file_len;
                continue;
            }
            let file_remaining_len = file_len - absolute_offset;

            let to_read_in_file: usize =
                std::cmp::min(file_remaining_len, piece_remaining_bytes as u64).try_into()?;
            trace!(
                "piece={}, file_idx={}, seeking to {}",
                piece_index, file_idx, absolute_offset,
            );
            update_hash_from_file(
                file_idx,
                fi,
                absolute_offset,
                self.files,
                &mut h,
                &mut buf,
                to_read_in_file,
            )
            .with_context(|| {
                format!(
                    "error reading {to_read_in_file} bytes, file_id: {file_idx} (\"{:?}\")",
                    fi.relative_filename
                )
            })?;

            piece_remaining_bytes -= to_read_in_file;

            if piece_remaining_bytes == 0 {
                break;
            }

            absolute_offset = 0;
        }

        if h.finish()? {
            trace!("piece={} hash matches", piece_index);
            return Ok(true);
        }
        let piece_length = self.metadata.lengths().piece_length(piece_index);
        let absolute_offset = self.metadata.lengths().piece_offset(piece_index);
        warn!(
            piece_length,
            absolute_offset, "the piece={} hash does not match", piece_index
        );
        Ok(false)
    }

    /// The SHA-256 leaves (one per 16 KiB block) of the part of a v2 file that lies in one of its
    /// pieces, read from disk. `piece_in_file` counts from the first piece of the file.
    ///
    /// The caller must have checked that we have this piece.
    #[allow(clippy::needless_return)]
    pub fn read_piece_leaves(
        &self,
        file: &crate::piece_verifier::V2DataFile,
        piece_in_file: u32,
        piece_length: u64,
    ) -> anyhow::Result<Vec<merkle::Hash>> {
        let file_idx = self
            .file_infos
            .iter()
            .position(|fi| {
                !fi.is_virtual() && fi.len == file.len && fi.offset_in_torrent == file.start
            })
            .context("the file of the piece is not in the file list")?;
        let start = u64::from(piece_in_file) * piece_length;
        anyhow::ensure!(start < file.len, "the piece is past the end of the file");
        let end = (start + piece_length).min(file.len);
        let mut buf = vec![0u8; merkle::BLOCK_SIZE];
        let mut leaves = Vec::with_capacity(
            usize::try_from((end - start).div_ceil(merkle::BLOCK_SIZE as u64)).unwrap_or(0),
        );
        let mut position = start;
        while position < end {
            let len = usize::try_from(end - position)
                .unwrap_or(usize::MAX)
                .min(merkle::BLOCK_SIZE);
            self.files
                .pread_exact(file_idx, position, &mut buf[..len])
                .with_context(|| {
                    format!("error reading {len} bytes at {position} of file {file_idx}")
                })?;
            leaves.push(merkle::sha256(&buf[..len]));
            position += len as u64;
        }
        return Ok(leaves);
    }

    #[allow(clippy::needless_return)]
    pub fn read_chunk(
        &self,
        who_sent: PeerHandle,
        chunk_info: &UploadRange,
        result_buf: &mut [u8],
    ) -> anyhow::Result<()> {
        if result_buf.len() < chunk_info.size as usize {
            anyhow::bail!("read_chunk(): not enough capacity in the provided buffer")
        }
        let mut absolute_offset = self
            .metadata
            .lengths()
            .upload_range_absolute_offset(chunk_info);
        let mut buf = &mut result_buf[..chunk_info.size as usize];

        for (file_idx, file_info) in self.file_infos.iter().enumerate() {
            let file_len = file_info.len;
            if absolute_offset >= file_len {
                absolute_offset -= file_len;
                continue;
            }
            let file_remaining_len = file_len - absolute_offset;
            let to_read_in_file = std::cmp::min(file_remaining_len, buf.len() as u64).try_into()?;

            trace!(
                "piece={}, handle={}, file_idx={}, seeking to {}. To read chunk: {:?}",
                chunk_info.piece_index, who_sent, file_idx, absolute_offset, &chunk_info
            );
            if file_info.attrs.padding {
                buf[..to_read_in_file].fill(0);
            } else {
                self.files
                    .pread_exact(file_idx, absolute_offset, &mut buf[..to_read_in_file])
                    .with_context(|| {
                        format!("error reading {to_read_in_file} bytes, file_id: {file_idx}")
                    })?;
            }

            buf = &mut buf[to_read_in_file..];

            if buf.is_empty() {
                break;
            }

            absolute_offset = 0;
        }

        anyhow::ensure!(buf.is_empty(), "chunk extends beyond torrent file layout");
        return Ok(());
    }

    pub fn write_chunk(
        &self,
        who_sent: PeerHandle,
        data: &Piece<ByteBuf<'a>>,
        chunk_info: &ChunkInfo,
    ) -> anyhow::Result<()> {
        let mut absolute_offset = self.metadata.lengths().chunk_absolute_offset(chunk_info);
        let mut data = DoubleBufHelper::new(data.data().0, data.data().1);

        for (file_idx, file_info) in self.file_infos.iter().enumerate() {
            let file_len = file_info.len;
            if absolute_offset > file_len {
                absolute_offset -= file_len;
                continue;
            }

            let remaining_len = file_len - absolute_offset;
            let to_write = std::cmp::min(data.len() as u64, remaining_len).try_into()?;

            trace!(
                "piece={}, chunk={:?}, handle={}, begin={}, file={}, writing {} bytes at {}",
                chunk_info.piece_index,
                chunk_info,
                who_sent,
                chunk_info.offset,
                file_idx,
                to_write,
                absolute_offset
            );
            let slices = data.as_ioslices(to_write);
            debug_assert_eq!(slices[0].len() + slices[1].len(), to_write);
            // Padding bytes are never stored, and a symlink owns no bytes at all (BEP 47).
            if !file_info.is_virtual() && to_write > 0 {
                let written = self
                    .files
                    .pwrite_all_vectored(file_idx, absolute_offset, slices)
                    .with_context(|| {
                        format!(
                            "error writing to file {file_idx} (\"{:?}\")",
                            file_info.relative_filename
                        )
                    })?;
                debug_assert_eq!(written, to_write);
            }
            data.advance(to_write);
            if data.is_empty() {
                break;
            }

            absolute_offset = 0;
        }

        Ok(())
    }
}
