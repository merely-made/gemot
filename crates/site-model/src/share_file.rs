use stickleback::edition::{EditionExt, EditionOperation};
use stickleback::{
    DropLimits, DropRecord, NativeDropError, decode_operation_record, operation_record,
    read_plain_drop, write_plain_drop,
};

pub(crate) const CHUNK_BYTES: usize = 500_000;

pub(crate) type Blobs = Vec<([u8; 32], Vec<u8>)>;

pub(crate) const MAX_RECORD_BYTES: u64 = 2 * CHUNK_BYTES as u64 + 1024;

#[derive(Debug)]
pub(crate) enum ShareFileError {
    File(NativeDropError),
    Shape(&'static str),
}

impl From<NativeDropError> for ShareFileError {
    fn from(error: NativeDropError) -> Self {
        Self::File(error)
    }
}

impl From<ShareFileError> for crate::clip_file::ClipFileError {
    fn from(error: ShareFileError) -> Self {
        match error {
            ShareFileError::File(e) => Self::File(e),
            ShareFileError::Shape(e) => Self::Shape(e),
        }
    }
}

impl From<ShareFileError> for crate::folder::FolderError {
    fn from(error: ShareFileError) -> Self {
        match error {
            ShareFileError::File(e) => Self::File(e),
            ShareFileError::Shape(e) => Self::Shape(e),
        }
    }
}

pub(crate) fn chunks(bytes: &[u8]) -> Vec<DropRecord> {
    let blob_hash = *blake3::hash(bytes).as_bytes();
    let chunk = |offset: usize, bytes: &[u8]| DropRecord::BlobChunk {
        blob_hash,
        offset: offset as u64,
        bytes: bytes.to_vec(),
    };
    if bytes.is_empty() {
        return vec![chunk(0, bytes)];
    }
    let pieces = bytes.chunks(CHUNK_BYTES).enumerate();
    pieces
        .map(|(at, piece)| chunk(at * CHUNK_BYTES, piece))
        .collect()
}

pub(crate) fn pack(
    operations: &[EditionOperation],
    content: Vec<DropRecord>,
    limits: DropLimits,
) -> Result<Vec<u8>, NativeDropError> {
    let operations = operations.iter().map(|o| operation_record(o, true));
    let records: Vec<_> = operations.chain(content).collect();
    let mut file = Vec::new();
    write_plain_drop(&mut file, &records, limits)?;
    Ok(file)
}

pub(crate) fn unpack(
    file: &[u8],
    limits: DropLimits,
) -> Result<(Vec<EditionOperation>, Blobs), ShareFileError> {
    let (_, records) = read_plain_drop(file, limits)?;
    let (mut operations, mut blobs) = (Vec::new(), Blobs::new());
    let mut seen = std::collections::BTreeSet::new();
    for record in records {
        match record {
            DropRecord::Operation { .. } if blobs.is_empty() => operations.push(
                decode_operation_record::<EditionExt>(&record)
                    .ok()
                    .flatten()
                    .ok_or(ShareFileError::Shape("an edition cannot be read"))?,
            ),
            DropRecord::BlobChunk {
                blob_hash,
                offset: 0,
                bytes,
            } if seen.insert(blob_hash) => blobs.push((blob_hash, bytes)),
            DropRecord::BlobChunk {
                blob_hash,
                offset,
                bytes,
            } => match blobs.last_mut() {
                Some((hash, held)) if *hash == blob_hash && held.len() as u64 == offset => {
                    held.extend(bytes);
                }
                _ => return Err(ShareFileError::Shape("its pieces are out of order")),
            },
            _ => return Err(ShareFileError::Shape("it holds something unexpected")),
        }
    }
    let intact = |(hash, bytes): &([u8; 32], Vec<u8>)| blake3::hash(bytes).as_bytes() == hash;
    if !blobs.iter().all(intact) {
        return Err(ShareFileError::Shape("a piece was changed"));
    }
    Ok((operations, blobs))
}
