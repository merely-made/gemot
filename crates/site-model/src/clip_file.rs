use std::fmt;

use stickleback::edition::{
    ContentRef, Edition, EditionError, EditionId, EditionKind, EditionLimits, EditionOperation,
    encode_evidence, merge_evidence,
};
use stickleback::{DropLimits, NativeDropError};

use crate::address::KnotAddress;
use crate::clip::{ClipError, ClipFrame, ClipPayloadV1, MAX_CLIP_BYTES, check_clip};
use crate::share_file;

pub const CLIP_FILE_EXTENSION: &str = "drop";
pub const MAX_CLIP_FILE_BYTES: usize = 3 * MAX_CLIP_BYTES;
const MAX_LINK_BYTES: usize = 4096;

const LIMITS: DropLimits = DropLimits {
    max_protected_bytes: MAX_CLIP_FILE_BYTES as u64,
    max_manifest_bytes: 256 * 1024,
    max_records: 1025,
    max_record_bytes: share_file::MAX_RECORD_BYTES,
};

#[derive(Debug)]
pub enum ClipFileError {
    File(NativeDropError),
    Shape(&'static str),
    Clip(ClipError),
    OlderThanKnown,
    #[cfg(feature = "named")]
    Named(crate::named::NamedError),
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
            #[cfg(feature = "named")]
            Self::Named(e) => e.fmt(f),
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
    Ok(share_file::pack(
        operations,
        share_file::chunks(payload),
        LIMITS,
    )?)
}

fn unpack(file: &[u8]) -> Result<(Vec<EditionOperation>, Vec<u8>), ClipFileError> {
    let (operations, mut blobs) = share_file::unpack(file, LIMITS)?;
    match (blobs.pop(), blobs.is_empty()) {
        (Some((_, payload)), true) => Ok((operations, payload)),
        (None, _) => Err(ClipFileError::Shape("the clip itself is missing")),
        _ => Err(ClipFileError::Shape("it holds something besides one clip")),
    }
}

pub(crate) struct CheckedClip {
    pub key: [u8; 32],
    pub edition: Edition,
    pub content: Vec<u8>,
    pub evidence: Vec<u8>,
    pub newer: Option<EditionId>,
}

pub(crate) fn check_clip_file(
    address: &KnotAddress,
    file: &[u8],
    remembered: Option<&[u8]>,
) -> Result<CheckedClip, ClipFileError> {
    let key = *address
        .log_key()
        .ok_or(ClipFileError::Clip(ClipError::Governed))?;
    let (operations, content) = unpack(file)?;
    let limits = EditionLimits::default();
    let chain = merge_evidence(&key, remembered, &encode_evidence(&operations), limits)?;
    let edition = check_clip(address, &chain, &content).map_err(|error| {
        let supplied_older = error == ClipError::PayloadMismatch
            && address.pin.is_none()
            && chain.editions().iter().any(|edition| {
                edition.id != chain.head().id
                    && edition.body.kind == EditionKind::Clip
                    && matches!(edition.body.content, ContentRef::Manifest { root }
                        if root.0 == *blake3::hash(&content).as_bytes())
            });
        if supplied_older {
            ClipFileError::OlderThanKnown
        } else {
            ClipFileError::Clip(error)
        }
    })?;
    let head = chain.head().id;
    Ok(CheckedClip {
        key,
        newer: (head != edition.id).then_some(head),
        edition,
        content,
        evidence: encode_evidence(chain.operations()),
    })
}

pub fn open_clip_file(
    address: &KnotAddress,
    file: &[u8],
    remembered: Option<&[u8]>,
) -> Result<OpenedClip, ClipFileError> {
    let checked = check_clip_file(address, file, remembered)?;
    if checked.edition.body.sealed.is_some() {
        return Err(ClipFileError::Clip(ClipError::Sealed));
    }
    let payload = ClipPayloadV1::decode(&checked.content).map_err(ClipFileError::Clip)?;
    Ok(OpenedClip {
        frame: ClipFrame {
            key: checked.key,
            edition: checked.edition,
            payload,
        },
        evidence: checked.evidence,
        newer: checked.newer,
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
