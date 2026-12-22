use std::fmt;

use stickleback::edition::{
    ContentRef, EditionError, EditionExt, EditionId, EditionKind, EditionLimits, EditionOperation,
    encode_evidence, merge_evidence,
};
use stickleback::{
    DropLimits, DropRecord, NativeDropError, decode_operation_record, operation_record,
    read_plain_drop, write_plain_drop,
};

use crate::address::KnotAddress;
use crate::clip::{ClipError, ClipFrame, MAX_CLIP_BYTES, open_clip};

pub const CLIP_FILE_EXTENSION: &str = "drop";
pub const MAX_CLIP_FILE_BYTES: usize = 2 * MAX_CLIP_BYTES;
const MAX_LINK_BYTES: usize = 4096;

const LIMITS: DropLimits = DropLimits {
    max_protected_bytes: MAX_CLIP_FILE_BYTES as u64,
    max_manifest_bytes: 256 * 1024,
    max_records: 1025,
    max_record_bytes: MAX_CLIP_BYTES as u64 + 1024,
};

#[derive(Debug)]
pub enum ClipFileError {
    File(NativeDropError),
    Shape(&'static str),
    Clip(ClipError),
    OlderThanKnown,
}

impl fmt::Display for ClipFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(e) => write!(f, "Clip file refused: {e}"),
            Self::Shape(e) => write!(f, "Clip file refused: {e}"),
            Self::Clip(e) => e.fmt(f),
            Self::OlderThanKnown => {
                f.write_str("This is an older edition than one already seen from this publisher")
            }
        }
    }
}
impl std::error::Error for ClipFileError {}

impl From<NativeDropError> for ClipFileError {
    fn from(error: NativeDropError) -> Self {
        Self::File(error)
    }
}

impl From<EditionError> for ClipFileError {
    fn from(error: EditionError) -> Self {
        Self::Clip(error.into())
    }
}

#[derive(Clone, Debug)]
pub struct OpenedClip {
    pub frame: ClipFrame,
    pub evidence: Vec<u8>,
    pub newer: Option<EditionId>,
}

pub fn pack_clip(
    operations: &[EditionOperation],
    payload: &[u8],
) -> Result<Vec<u8>, ClipFileError> {
    let mut records: Vec<_> = operations
        .iter()
        .map(|operation| operation_record(operation, true))
        .collect();
    records.push(DropRecord::BlobChunk {
        blob_hash: *blake3::hash(payload).as_bytes(),
        offset: 0,
        bytes: payload.to_vec(),
    });
    let mut file = Vec::new();
    write_plain_drop(&mut file, &records, LIMITS)?;
    Ok(file)
}

fn unpack(file: &[u8]) -> Result<(Vec<EditionOperation>, Vec<u8>), ClipFileError> {
    let (_, records) = read_plain_drop(file, LIMITS)?;
    let (mut operations, mut payload) = (Vec::new(), None);
    for record in &records {
        match record {
            DropRecord::Operation { .. } => operations.push(
                decode_operation_record::<EditionExt>(record)
                    .map_err(|_| ClipFileError::Shape("an edition cannot be read"))?
                    .ok_or(ClipFileError::Shape("an edition cannot be read"))?,
            ),
            DropRecord::BlobChunk {
                blob_hash,
                offset: 0,
                bytes,
            } if payload.is_none() && blake3::hash(bytes).as_bytes() == blob_hash => {
                payload = Some(bytes.clone());
            }
            _ => return Err(ClipFileError::Shape("it holds something besides one clip")),
        }
    }
    let payload = payload.ok_or(ClipFileError::Shape("the clip itself is missing"))?;
    Ok((operations, payload))
}

pub fn open_clip_file(
    address: &KnotAddress,
    file: &[u8],
    remembered: Option<&[u8]>,
) -> Result<OpenedClip, ClipFileError> {
    let key = address
        .log_key()
        .ok_or(ClipFileError::Clip(ClipError::Governed))?;
    let (operations, payload) = unpack(file)?;
    let limits = EditionLimits::default();
    let chain = merge_evidence(key, remembered, &encode_evidence(&operations), limits)?;
    let frame = open_clip(address, chain.operations(), &payload).map_err(|error| {
        let supplied_older = error == ClipError::PayloadMismatch
            && address.pin.is_none()
            && chain.editions().iter().any(|edition| {
                edition.id != chain.head().id
                    && edition.body.kind == EditionKind::Clip
                    && matches!(edition.body.content, ContentRef::Manifest { root }
                        if root.0 == *blake3::hash(&payload).as_bytes())
            });
        if supplied_older {
            ClipFileError::OlderThanKnown
        } else {
            ClipFileError::Clip(error)
        }
    })?;
    let head = chain.head().id;
    Ok(OpenedClip {
        newer: (head != frame.edition.id).then_some(head),
        evidence: encode_evidence(chain.operations()),
        frame,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipLink {
    pub address: KnotAddress,
    pub page: Option<String>,
}

impl ClipLink {
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.len() > MAX_LINK_BYTES {
            return None;
        }
        let (page, address) = match text.split_once('#') {
            Some((page, address)) if !page.is_empty() => (Some(page.to_owned()), address),
            _ => (None, text),
        };
        let address = KnotAddress::parse(address).ok()?;
        address.log_key()?;
        address.pin?;
        Some(Self { address, page })
    }

    pub fn file_name(&self) -> Option<String> {
        let pin = blake3::Hash::from_bytes(self.address.pin?).to_hex();
        Some(format!("{pin}.{CLIP_FILE_EXTENSION}"))
    }
}

impl fmt::Display for ClipLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(page) = &self.page {
            write!(f, "{page}#")?;
        }
        self.address.fmt(f)
    }
}
