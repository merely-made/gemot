use std::fmt;

use serde::{Deserialize, Serialize};
use stickleback::edition::{
    ContentRef, Edition, EditionBody, EditionChain, EditionError, EditionId, EditionKind,
    EditionLimits, EditionOperation, EditionWriter, Provenance, verify_edition_chain,
};

use crate::address::{AddressHost, KnotAddress};

pub const CLIP_PATH: &str = "clip";
pub const MAX_CLIP_BYTES: usize = 1_048_576;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClipPayloadV1 {
    pub version: u8,
    pub source_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    pub knot_body: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ClipError {
    Edition(EditionError),
    Governed,
    PinNotInEvidence,
    NotAClip,
    Sealed,
    PayloadMismatch,
    Payload(String),
}

impl fmt::Display for ClipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Edition(e) => e.fmt(f),
            Self::Governed => f.write_str("A Moot-anchored address is opened through its Moot"),
            Self::PinNotInEvidence => f.write_str("The pinned edition is not in the evidence"),
            Self::NotAClip => f.write_str("The edition is not a clip"),
            Self::Sealed => f.write_str("This clip is only for the people it names"),
            Self::PayloadMismatch => f.write_str("The clip payload does not match the edition"),
            Self::Payload(e) => write!(f, "Clip payload refused: {e}"),
        }
    }
}
impl std::error::Error for ClipError {}

impl From<EditionError> for ClipError {
    fn from(error: EditionError) -> Self {
        Self::Edition(error)
    }
}

impl ClipPayloadV1 {
    pub fn new(source_url: &str, title: Option<&str>, selector: Option<&str>, body: &str) -> Self {
        Self {
            version: 1,
            source_url: source_url.into(),
            title: title.map(Into::into),
            selector: selector.map(Into::into),
            knot_body: body.into(),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, ClipError> {
        if self.version != 1 || self.source_url.is_empty() {
            return Err(ClipError::Payload(
                "unsupported version or empty source".into(),
            ));
        }
        let bytes = serde_json::to_vec(self).map_err(|e| ClipError::Payload(e.to_string()))?;
        if bytes.len() > MAX_CLIP_BYTES {
            return Err(ClipError::Payload("exceeds the byte limit".into()));
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ClipError> {
        if bytes.len() > MAX_CLIP_BYTES {
            return Err(ClipError::Payload("exceeds the byte limit".into()));
        }
        let payload: Self =
            serde_json::from_slice(bytes).map_err(|e| ClipError::Payload(e.to_string()))?;
        if payload.encode()? != bytes {
            return Err(ClipError::Payload("not canonically encoded".into()));
        }
        Ok(payload)
    }

    pub fn digest(&self) -> Result<EditionId, ClipError> {
        Ok(EditionId(*blake3::hash(&self.encode()?).as_bytes()))
    }
}

pub fn clip_body(
    payload: &ClipPayloadV1,
    tool: &str,
    created_ms: u64,
) -> Result<EditionBody, ClipError> {
    Ok(EditionBody {
        kind: EditionKind::Clip,
        content: ContentRef::Manifest {
            root: payload.digest()?,
        },
        provenance: Provenance {
            source: tool.into(),
            created_ms,
        },
        fork_of: None,
        hints: Vec::new(),
        sealed: None,
    })
}

pub fn clip_address(key: [u8; 32], edition: EditionId) -> KnotAddress {
    KnotAddress {
        host: AddressHost::LogKey(key),
        path: CLIP_PATH.into(),
        pin: Some(edition.0),
    }
}

#[derive(Clone, Debug)]
pub struct ClipFrame {
    pub key: [u8; 32],
    pub edition: Edition,
    pub payload: ClipPayloadV1,
}

pub(crate) fn check_clip(
    address: &KnotAddress,
    chain: &EditionChain,
    content: &[u8],
) -> Result<Edition, ClipError> {
    let edition = match address.pin {
        Some(pin) => chain
            .get(&EditionId(pin))
            .ok_or(ClipError::PinNotInEvidence)?,
        None => chain.head(),
    };
    let ContentRef::Manifest { root } = edition.body.content else {
        return Err(ClipError::NotAClip);
    };
    if edition.body.kind != EditionKind::Clip {
        return Err(ClipError::NotAClip);
    }
    if content.len() > MAX_CLIP_BYTES {
        return Err(ClipError::Payload("exceeds the byte limit".into()));
    }
    if root.0 != *blake3::hash(content).as_bytes() {
        return Err(ClipError::PayloadMismatch);
    }
    Ok(edition.clone())
}

pub fn open_clip(
    address: &KnotAddress,
    operations: &[EditionOperation],
    payload_bytes: &[u8],
) -> Result<ClipFrame, ClipError> {
    let key = *address.log_key().ok_or(ClipError::Governed)?;
    let chain = verify_edition_chain(&key, operations, EditionLimits::default())?;
    let edition = check_clip(address, &chain, payload_bytes)?;
    if edition.body.sealed.is_some() {
        return Err(ClipError::Sealed);
    }
    Ok(ClipFrame {
        key,
        edition,
        payload: ClipPayloadV1::decode(payload_bytes)?,
    })
}

pub fn fork_body(
    frame: &ClipFrame,
    payload: &ClipPayloadV1,
    tool: &str,
    created_ms: u64,
) -> Result<EditionBody, ClipError> {
    let mut body = clip_body(payload, tool, created_ms)?;
    body.fork_of = Some(frame.edition.id);
    let hint = clip_address(frame.key, frame.edition.id).to_string();
    if hint.len() <= EditionLimits::default().max_text_bytes {
        body.hints.push(hint);
    }
    Ok(body)
}

pub fn republish(
    frame: &ClipFrame,
    writer: &mut EditionWriter,
    payload: Option<&ClipPayloadV1>,
    tool: &str,
    created_ms: u64,
) -> Result<(EditionOperation, Vec<u8>), ClipError> {
    let payload = payload.unwrap_or(&frame.payload);
    let operation = writer.append(&fork_body(frame, payload, tool, created_ms)?)?;
    Ok((operation, payload.encode()?))
}
