use std::fmt;

use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_rust_crypto::HpkeRustCrypto;
use insigne::document::Role;
use insigne::document::directory::Directory;
use p2panda_encryption::crypto::Rng;
use p2panda_encryption::crypto::xchacha20::{x_aead_decrypt, x_aead_encrypt};
use stickleback::edition::{ContentRef, EditionBody, EditionId, EditionOperation, SealedMarker};

use crate::address::KnotAddress;
use crate::clip::{ClipFrame, ClipPayloadV1, MAX_CLIP_BYTES, clip_body};
use crate::clip_file::{CheckedClip, ClipFileError, OpenedClip, check_clip_file, pack_clip};
use crate::folder::{Checked, Folder, FolderError, LIMITS, OpenedFolder, check_file, share_body};
use crate::share_file;
use crate::shared_link::{Shared, SharedError, SharedKind};

pub const NAMED_SCHEME: &str = "mere/named/v1/x25519-hkdf-sha256-chacha20poly1305";
pub const READER_LABEL: &str = "share";
pub const MAX_READERS: usize = 256;

const MAGIC: &[u8; 8] = b"MERENMD1";
const KEM_BYTES: usize = 32;
const TAG_BYTES: usize = 16;
const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 24;
const SLOT_BYTES: usize = KEM_BYTES + KEY_BYTES + TAG_BYTES;
const FIXED_BYTES: usize = MAGIC.len() + 2 + NONCE_BYTES;
pub const MAX_ENVELOPE_OVERHEAD: usize = FIXED_BYTES + MAX_READERS * SLOT_BYTES + TAG_BYTES;
pub const MAX_LOCK_BYTES: usize = 1 + 32 + FIXED_BYTES + MAX_READERS * SLOT_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamedError {
    Readers,
    Shape,
    Encrypt,
    NotForThisReader,
}

impl fmt::Display for NamedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Readers => "Name between 1 and 256 different reader keys",
            Self::Shape => "The locked content cannot be read",
            Self::Encrypt => "The content could not be locked for its readers",
            Self::NotForThisReader => "This is only for the people it names",
        })
    }
}
impl std::error::Error for NamedError {}

impl From<NamedError> for FolderError {
    fn from(error: NamedError) -> Self {
        Self::Named(error)
    }
}

impl From<NamedError> for ClipFileError {
    fn from(error: NamedError) -> Self {
        Self::Named(error)
    }
}

pub fn reader_keys(directory: &Directory, persona: &uuid::Uuid) -> Vec<[u8; 32]> {
    let devices = directory.devices(persona);
    let keys = devices.filter_map(|(_, device)| {
        let keys = device.document().keys(Role::Agree);
        keys.get(READER_LABEL).copied()
    });
    keys.collect()
}

fn hpke() -> Hpke<HpkeRustCrypto> {
    Hpke::new(
        Mode::Base,
        KemAlgorithm::DhKem25519,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::ChaCha20Poly1305,
    )
}

fn context(author: &[u8; 32], use_: &str) -> Vec<u8> {
    [
        NAMED_SCHEME.as_bytes(),
        b"\0",
        use_.as_bytes(),
        b"\0",
        author,
    ]
    .concat()
}

fn seal(
    author: &[u8; 32],
    use_: &str,
    readers: &[[u8; 32]],
    plain: &[u8],
) -> Result<Vec<u8>, NamedError> {
    let mut readers = readers.to_vec();
    readers.sort_unstable();
    readers.dedup();
    if readers.is_empty() || readers.len() > MAX_READERS {
        return Err(NamedError::Readers);
    }
    let rng = Rng::default();
    let key: [u8; KEY_BYTES] = rng.random_array().map_err(|_| NamedError::Encrypt)?;
    let nonce: [u8; NONCE_BYTES] = rng.random_array().map_err(|_| NamedError::Encrypt)?;
    let info = context(author, use_);
    let mut envelope = MAGIC.to_vec();
    envelope.extend((readers.len() as u16).to_be_bytes());
    envelope.extend(nonce);
    let mut slots = Vec::new();
    for reader in readers {
        let reader = HpkePublicKey::new(reader.to_vec());
        let (kem_output, ciphertext) = hpke()
            .seal(&reader, &info, &[], &key, None, None, None)
            .map_err(|_| NamedError::Encrypt)?;
        slots.push([kem_output, ciphertext].concat());
    }
    slots.sort_unstable();
    envelope.extend(slots.concat());
    let body_context = [info.as_slice(), envelope.as_slice()].concat();
    let body =
        x_aead_encrypt(&key, plain, nonce, Some(&body_context)).map_err(|_| NamedError::Encrypt)?;
    envelope.extend(body);
    Ok(envelope)
}

/// What a reader's device needs to unlock named content. It holds none of the content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lock {
    kind: SharedKind,
    author: [u8; 32],
    head: Vec<u8>,
}

/// Opens one locked clip or folder and nothing else.
#[derive(Clone, PartialEq, Eq)]
pub struct ContentKey([u8; KEY_BYTES]);

impl ContentKey {
    pub fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }
}

impl fmt::Debug for ContentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContentKey(..)")
    }
}

fn head_bytes(envelope: &[u8]) -> Result<usize, NamedError> {
    let rest = envelope.strip_prefix(MAGIC).ok_or(NamedError::Shape)?;
    let (count, _) = rest.split_first_chunk::<2>().ok_or(NamedError::Shape)?;
    let count = usize::from(u16::from_be_bytes(*count));
    let bytes = FIXED_BYTES + count * SLOT_BYTES;
    if count == 0 || count > MAX_READERS || envelope.len() < bytes {
        return Err(NamedError::Shape);
    }
    Ok(bytes)
}

impl Lock {
    fn of(kind: SharedKind, author: [u8; 32], envelope: &[u8]) -> Result<Self, NamedError> {
        let head = envelope[..head_bytes(envelope)?].to_vec();
        Ok(Self { kind, author, head })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let kind = match self.kind {
            SharedKind::Clip => 0,
            SharedKind::Folder => 1,
        };
        [&[kind], self.author.as_slice(), &self.head].concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NamedError> {
        let (kind, rest) = bytes.split_first().ok_or(NamedError::Shape)?;
        let (author, head) = rest.split_first_chunk::<32>().ok_or(NamedError::Shape)?;
        let kind = match kind {
            0 => SharedKind::Clip,
            1 => SharedKind::Folder,
            _ => return Err(NamedError::Shape),
        };
        if head_bytes(head)? != head.len() {
            return Err(NamedError::Shape);
        }
        Ok(Self {
            kind,
            author: *author,
            head: head.to_vec(),
        })
    }

    /// The key to the content, for a reader it names.
    pub fn key(&self, reader: &[u8; 32]) -> Result<ContentKey, NamedError> {
        let info = context(&self.author, use_of(self.kind));
        let secret = HpkePrivateKey::new(reader.to_vec());
        self.head[FIXED_BYTES..]
            .chunks_exact(SLOT_BYTES)
            .find_map(|slot| {
                let (kem_output, ciphertext) = slot.split_at(KEM_BYTES);
                let key = hpke()
                    .open(
                        kem_output,
                        &secret,
                        &info,
                        &[],
                        ciphertext,
                        None,
                        None,
                        None,
                    )
                    .ok()?;
                <[u8; KEY_BYTES]>::try_from(key).ok().map(ContentKey)
            })
            .ok_or(NamedError::NotForThisReader)
    }

    fn open(&self, key: &ContentKey, envelope: &[u8]) -> Result<Vec<u8>, NamedError> {
        let nonce = self.head[FIXED_BYTES - NONCE_BYTES..FIXED_BYTES]
            .try_into()
            .map_err(|_| NamedError::Shape)?;
        let info = context(&self.author, use_of(self.kind));
        let body_context = [info.as_slice(), &self.head].concat();
        let body = &envelope[self.head.len()..];
        x_aead_decrypt(&key.0, body, nonce, Some(&body_context)).map_err(|_| NamedError::Shape)
    }
}

fn use_of(kind: SharedKind) -> &'static str {
    match kind {
        SharedKind::Clip => "clip",
        SharedKind::Folder => "folder",
    }
}

fn mark(body: &mut EditionBody, envelope: &[u8]) {
    body.content = ContentRef::Manifest {
        root: EditionId(*blake3::hash(envelope).as_bytes()),
    };
    body.sealed = Some(SealedMarker {
        scheme: NAMED_SCHEME.into(),
    });
}

fn is_named(body: &EditionBody) -> bool {
    body.sealed
        .as_ref()
        .is_some_and(|marker| marker.scheme == NAMED_SCHEME)
}

#[derive(Clone, Debug)]
pub struct NamedContent {
    pub body: EditionBody,
    envelope: Vec<u8>,
}

pub fn name_folder(
    author: &[u8; 32],
    readers: &[[u8; 32]],
    folder: &Folder,
    tool: &str,
    created_ms: u64,
) -> Result<NamedContent, FolderError> {
    let envelope = seal(
        author,
        use_of(SharedKind::Folder),
        readers,
        &folder.to_bytes()?,
    )?;
    let mut body = share_body(EditionId([0; 32]), tool, created_ms);
    mark(&mut body, &envelope);
    Ok(NamedContent { body, envelope })
}

pub fn pack_named_folder(
    operations: &[EditionOperation],
    content: &NamedContent,
) -> Result<Vec<u8>, FolderError> {
    let chunks = share_file::chunks(&content.envelope);
    Ok(share_file::pack(operations, chunks, LIMITS)?)
}

fn locked_folder(
    address: &KnotAddress,
    file: &[u8],
    remembered: Option<&[u8]>,
) -> Result<(Checked, Lock, Vec<u8>), FolderError> {
    let mut checked = check_file(address, file, remembered)?;
    if !is_named(&checked.edition.body) {
        return Err(FolderError::Shape("it is not locked for named people"));
    }
    let blobs = std::mem::take(&mut checked.blobs);
    let [(_, envelope)] = blobs.as_slice() else {
        return Err(FolderError::Shape("it holds something unexpected"));
    };
    let lock = Lock::of(SharedKind::Folder, checked.key, envelope)?;
    let envelope = envelope.to_vec();
    Ok((checked, lock, envelope))
}

pub fn open_named_folder(
    address: &KnotAddress,
    file: &[u8],
    reader: &[u8; 32],
    remembered: Option<&[u8]>,
) -> Result<OpenedFolder, FolderError> {
    let (checked, lock, envelope) = locked_folder(address, file, remembered)?;
    let plain = lock.open(&lock.key(reader)?, &envelope)?;
    Ok(checked.opened(Folder::from_bytes(&plain)?))
}

pub fn name_clip(
    author: &[u8; 32],
    readers: &[[u8; 32]],
    clip: &ClipPayloadV1,
    tool: &str,
    created_ms: u64,
) -> Result<NamedContent, ClipFileError> {
    let plain = clip.encode().map_err(ClipFileError::Clip)?;
    if plain.len() + MAX_ENVELOPE_OVERHEAD > MAX_CLIP_BYTES {
        return Err(ClipFileError::Shape("it is too large"));
    }
    let mut body = clip_body(clip, tool, created_ms).map_err(ClipFileError::Clip)?;
    let envelope = seal(author, use_of(SharedKind::Clip), readers, &plain)?;
    mark(&mut body, &envelope);
    Ok(NamedContent { body, envelope })
}

pub fn pack_named_clip(
    operations: &[EditionOperation],
    content: &NamedContent,
) -> Result<Vec<u8>, ClipFileError> {
    pack_clip(operations, &content.envelope)
}

fn locked_clip(
    address: &KnotAddress,
    file: &[u8],
    remembered: Option<&[u8]>,
) -> Result<(CheckedClip, Lock), ClipFileError> {
    let checked = check_clip_file(address, file, remembered)?;
    if !is_named(&checked.edition.body) {
        return Err(ClipFileError::Shape("it is not locked for named people"));
    }
    let lock = Lock::of(SharedKind::Clip, checked.key, &checked.content)?;
    Ok((checked, lock))
}

fn unlocked_clip(checked: CheckedClip, plain: &[u8]) -> Result<OpenedClip, ClipFileError> {
    let payload = ClipPayloadV1::decode(plain).map_err(ClipFileError::Clip)?;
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

pub fn open_named_clip(
    address: &KnotAddress,
    file: &[u8],
    reader: &[u8; 32],
    remembered: Option<&[u8]>,
) -> Result<OpenedClip, ClipFileError> {
    let (checked, lock) = locked_clip(address, file, remembered)?;
    let plain = lock.open(&lock.key(reader)?, &checked.content)?;
    unlocked_clip(checked, &plain)
}

/// The lock on a sound file, to send to the device that holds the reader's key.
pub fn lock_on(
    address: &KnotAddress,
    file: &[u8],
    remembered: Option<&[u8]>,
) -> Result<Lock, SharedError> {
    match SharedKind::of(address) {
        SharedKind::Clip => locked_clip(address, file, remembered)
            .map(|(_, lock)| lock)
            .map_err(SharedError::Clip),
        SharedKind::Folder => locked_folder(address, file, remembered)
            .map(|(_, lock, _)| lock)
            .map_err(SharedError::Folder),
    }
}

/// Opens a locked file with the key that [`Lock::key`] gave for it.
pub fn open_with_key(
    address: &KnotAddress,
    file: &[u8],
    key: &ContentKey,
    remembered: Option<&[u8]>,
) -> Result<Shared, SharedError> {
    match SharedKind::of(address) {
        SharedKind::Clip => locked_clip(address, file, remembered)
            .and_then(|(checked, lock)| {
                let plain = lock.open(key, &checked.content)?;
                unlocked_clip(checked, &plain)
            })
            .map(Shared::from)
            .map_err(SharedError::Clip),
        SharedKind::Folder => locked_folder(address, file, remembered)
            .and_then(|(checked, lock, envelope)| {
                let plain = lock.open(key, &envelope)?;
                Ok(checked.opened(Folder::from_bytes(&plain)?))
            })
            .map(Shared::from)
            .map_err(SharedError::Folder),
    }
}
