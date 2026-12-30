use std::io::BufWriter;

use bencode::bencode_serialize_to_writer;
use buffers::ByteBufOwned;
use bytes::Bytes;
use librqbit_core::Id20;
use librqbit_core::torrent_metainfo::TorrentMetaV1Info;
use sha1w::ISha1;

pub(super) fn compute_info_hash(
    t: &TorrentMetaV1Info<ByteBufOwned>,
) -> anyhow::Result<(Id20, Bytes)> {
    let mut writer = BufWriter::new(Vec::new());
    bencode_serialize_to_writer(t, &mut writer)?;
    let bytes: Bytes = writer
        .into_inner()
        .map_err(|_| anyhow::anyhow!("into_inner errored"))?
        .into();
    let hash = Id20::new({
        let mut h = sha1w::Sha1::new();
        h.update(&bytes);
        h.finish()
    });
    Ok((hash, bytes))
}

/// Accumulates data into pieces and their SHA-1 hashes.
pub(super) struct PieceHasher {
    piece_length: u32,
    filled: u32,
    checksum: sha1w::Sha1,
    hashes: Vec<u8>,
    /// Absolute offset in the torrent's flat byte space.
    pub(super) offset: u64,
}

impl PieceHasher {
    pub(super) fn new(piece_length: u32) -> Self {
        return Self {
            piece_length,
            filled: 0,
            checksum: sha1w::Sha1::new(),
            hashes: Vec::new(),
            offset: 0,
        };
    }

    pub(super) fn update(&mut self, mut data: &[u8]) {
        self.offset += data.len() as u64;
        while !data.is_empty() {
            let room = self.piece_length - self.filled;
            let take = u32::try_from(data.len()).map_or(room, |l| l.min(room));
            let (chunk, rest) = data.split_at(take as usize);
            self.checksum.update(chunk);
            self.filled += take;
            data = rest;
            if self.filled == self.piece_length {
                let checksum = std::mem::replace(&mut self.checksum, sha1w::Sha1::new());
                self.hashes.extend_from_slice(&checksum.finish());
                self.filled = 0;
            }
        }
    }

    /// Feed `len` zero bytes (padding).
    pub(super) fn update_zeros(&mut self, mut len: u64) {
        const ZEROS: [u8; 8192] = [0; 8192];
        while len > 0 {
            let n = usize::try_from(len).map_or(ZEROS.len(), |l| l.min(ZEROS.len()));
            self.update(&ZEROS[..n]);
            len -= ZEROS[..n].len() as u64;
        }
    }

    pub(super) fn finish(mut self) -> Vec<u8> {
        if self.filled > 0 {
            self.hashes.extend_from_slice(&self.checksum.finish());
        }
        return self.hashes;
    }
}
