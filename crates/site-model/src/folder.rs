use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use stickleback::edition::{
    ContentRef, Edition, EditionBody, EditionError, EditionId, EditionKind, EditionLimits,
    EditionOperation, Provenance, encode_evidence, merge_evidence,
};
use stickleback::{DropLimits, DropRecord, NativeDropError};

use crate::address::{AddressHost, KnotAddress};
use crate::share_file;

pub const FOLDER_PATH: &str = "folder";
pub const MAX_FOLDER_FILES: usize = 4096;
pub const MAX_FOLDER_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_FOLDER_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_FOLDER_FILE_BYTES: usize = 2 * MAX_FOLDER_BYTES + 8 * 1024 * 1024;

pub(crate) const LIMITS: DropLimits = DropLimits {
    max_protected_bytes: MAX_FOLDER_FILE_BYTES as u64,
    max_manifest_bytes: 2 * 1024 * 1024,
    max_records: 16_384,
    max_record_bytes: share_file::MAX_RECORD_BYTES,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderFile {
    pub path: String,
    pub media_type: String,
    pub byte_len: u64,
    pub digest: EditionId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderManifestV1 {
    pub version: u8,
    pub title: String,
    pub files: Vec<FolderFile>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Folder {
    manifest: FolderManifestV1,
    contents: Vec<Vec<u8>>,
}

#[derive(Debug)]
pub enum FolderError {
    Edition(EditionError),
    File(NativeDropError),
    Shape(&'static str),
    Path(String),
    Governed,
    PinNotInEvidence,
    NotAFolder,
    Sealed,
    ContentMismatch,
    OlderThanKnown,
    #[cfg(feature = "named")]
    Named(crate::named::NamedError),
}

impl fmt::Display for FolderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Edition(e) => e.fmt(f),
            Self::File(e) => write!(f, "Folder file refused: {e}"),
            Self::Shape(e) => write!(f, "Folder file refused: {e}"),
            Self::Path(e) => write!(f, "Folder path refused: {e}"),
            Self::Governed => f.write_str("A Moot-anchored address is opened through its Moot"),
            Self::PinNotInEvidence => f.write_str("The pinned edition is not in the evidence"),
            Self::NotAFolder => f.write_str("The edition is not a folder"),
            Self::Sealed => f.write_str("This folder is only for the people it names"),
            Self::ContentMismatch => f.write_str("The folder does not match the edition"),
            Self::OlderThanKnown => {
                f.write_str("This is an older edition than one already seen from this publisher")
            }
            #[cfg(feature = "named")]
            Self::Named(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for FolderError {}

impl From<EditionError> for FolderError {
    fn from(error: EditionError) -> Self {
        Self::Edition(error)
    }
}

impl From<NativeDropError> for FolderError {
    fn from(error: NativeDropError) -> Self {
        Self::File(error)
    }
}

const RESERVED: [&str; 4] = ["con", "prn", "aux", "nul"];

fn reserved(part: &str) -> bool {
    let stem = part
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_lowercase();
    let numbered = |prefix: &str| {
        stem.strip_prefix(prefix).is_some_and(|rest| {
            let mut rest = rest.chars();
            matches!(rest.next(), Some('1'..='9' | '¹' | '²' | '³')) && rest.next().is_none()
        })
    };
    RESERVED.contains(&stem.as_str()) || numbered("com") || numbered("lpt")
}

fn check_path(path: &str) -> Result<(), FolderError> {
    let unsafe_part = |part: &str| {
        part.is_empty()
            || part.ends_with(['.', ' '])
            || part
                .chars()
                .any(|c| c.is_control() || r#"\:*?"<>|"#.contains(c))
            || reserved(part)
    };
    if path.len() > 1024 || path.split('/').any(unsafe_part) {
        return Err(FolderError::Path(path.escape_debug().to_string()));
    }
    Ok(())
}

impl FolderManifestV1 {
    fn check(&self) -> Result<(), FolderError> {
        if self.version != 1 || self.files.is_empty() || self.files.len() > MAX_FOLDER_FILES {
            return Err(FolderError::Shape("unsupported version or file count"));
        }
        if !self.files.is_sorted_by(|a, b| a.path < b.path) {
            return Err(FolderError::Shape("its files are not in order"));
        }
        let mut files = BTreeSet::new();
        for file in &self.files {
            check_path(&file.path)?;
            if !files.insert(file.path.to_lowercase()) {
                return Err(FolderError::Path(file.path.clone()));
            }
        }
        for path in &files {
            let mut parents = path.match_indices('/').map(|(at, _)| &path[..at]);
            if parents.any(|parent| files.contains(parent)) {
                return Err(FolderError::Path(path.clone()));
            }
        }
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>, FolderError> {
        self.check()?;
        let bytes = serde_json::to_vec(self)
            .map_err(|_| FolderError::Shape("its list cannot be written"))?;
        if bytes.len() > MAX_FOLDER_MANIFEST_BYTES {
            return Err(FolderError::Shape("its list is too long"));
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self, FolderError> {
        if bytes.len() > MAX_FOLDER_MANIFEST_BYTES {
            return Err(FolderError::Shape("its list is too long"));
        }
        let manifest: Self = serde_json::from_slice(bytes)
            .map_err(|_| FolderError::Shape("its list cannot be read"))?;
        if manifest.encode()? != bytes {
            return Err(FolderError::Shape("its list is not canonically encoded"));
        }
        Ok(manifest)
    }
}

impl Folder {
    pub fn new(
        title: &str,
        files: impl IntoIterator<Item = (String, String, Vec<u8>)>,
    ) -> Result<Self, FolderError> {
        let mut files: Vec<_> = files.into_iter().collect();
        files.sort_by(|a, b| a.0.cmp(&b.0));
        let (mut listed, mut contents) = (Vec::new(), Vec::new());
        for (path, media_type, bytes) in files {
            listed.push(FolderFile {
                path,
                media_type,
                byte_len: bytes.len() as u64,
                digest: EditionId(*blake3::hash(&bytes).as_bytes()),
            });
            contents.push(bytes);
        }
        let manifest = FolderManifestV1 {
            version: 1,
            title: title.into(),
            files: listed,
        };
        let folder = Self { manifest, contents };
        folder.check_size()?;
        Ok(folder)
    }

    fn check_size(&self) -> Result<(), FolderError> {
        let held: usize = self.contents.iter().map(Vec::len).sum();
        if self.manifest.encode()?.len() + held > MAX_FOLDER_BYTES {
            return Err(FolderError::Shape("it is too large"));
        }
        Ok(())
    }

    pub fn manifest(&self) -> &FolderManifestV1 {
        &self.manifest
    }

    pub fn files(&self) -> impl Iterator<Item = (&FolderFile, &[u8])> {
        let contents = self.contents.iter().map(Vec::as_slice);
        self.manifest.files.iter().zip(contents)
    }

    pub fn root(&self) -> Result<EditionId, FolderError> {
        let bytes = self.manifest.encode()?;
        Ok(EditionId(*blake3::hash(&bytes).as_bytes()))
    }

    pub(crate) fn records(&self) -> Result<Vec<DropRecord>, FolderError> {
        let mut records = share_file::chunks(&self.manifest.encode()?);
        let mut written = BTreeSet::new();
        for (file, bytes) in self.files() {
            if written.insert(file.digest.0) {
                records.extend(share_file::chunks(bytes));
            }
        }
        Ok(records)
    }

    pub(crate) fn from_blobs(blobs: share_file::Blobs) -> Result<Self, FolderError> {
        let mut blobs = blobs.into_iter();
        let (_, manifest) = blobs
            .next()
            .ok_or(FolderError::Shape("its list is missing"))?;
        let manifest = FolderManifestV1::decode(&manifest)?;
        let blobs: std::collections::BTreeMap<_, _> = blobs.collect();
        let mut used = BTreeSet::new();
        let mut contents = Vec::new();
        for file in &manifest.files {
            let bytes = blobs
                .get(&file.digest.0)
                .filter(|bytes| bytes.len() as u64 == file.byte_len)
                .ok_or(FolderError::Shape("a listed file is missing"))?;
            used.insert(file.digest.0);
            contents.push(bytes.clone());
        }
        if used.len() != blobs.len() {
            return Err(FolderError::Shape("it holds a file its list leaves out"));
        }
        let folder = Self { manifest, contents };
        folder.check_size()?;
        Ok(folder)
    }

    #[cfg(feature = "named")]
    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>, FolderError> {
        let manifest = self.manifest.encode()?;
        let mut bytes = (manifest.len() as u32).to_be_bytes().to_vec();
        bytes.extend(manifest);
        bytes.extend(self.contents.concat());
        Ok(bytes)
    }

    #[cfg(feature = "named")]
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, FolderError> {
        let missing = || FolderError::Shape("a listed file is missing");
        let (len, rest) = bytes.split_first_chunk::<4>().ok_or_else(missing)?;
        let len = u32::from_be_bytes(*len) as usize;
        let (manifest, mut rest) = rest.split_at_checked(len).ok_or_else(missing)?;
        let manifest = FolderManifestV1::decode(manifest)?;
        let mut contents = Vec::new();
        for file in &manifest.files {
            let len = usize::try_from(file.byte_len).map_err(|_| missing())?;
            let (content, after) = rest.split_at_checked(len).ok_or_else(missing)?;
            if blake3::hash(content).as_bytes() != &file.digest.0 {
                return Err(FolderError::Shape("a piece was changed"));
            }
            contents.push(content.to_vec());
            rest = after;
        }
        if !rest.is_empty() {
            return Err(FolderError::Shape("it holds a file its list leaves out"));
        }
        let folder = Self { manifest, contents };
        folder.check_size()?;
        Ok(folder)
    }
}

pub fn folder_body(
    folder: &Folder,
    tool: &str,
    created_ms: u64,
) -> Result<EditionBody, FolderError> {
    Ok(share_body(folder.root()?, tool, created_ms))
}

pub(crate) fn share_body(root: EditionId, tool: &str, created_ms: u64) -> EditionBody {
    EditionBody {
        kind: EditionKind::Share,
        content: ContentRef::Manifest { root },
        provenance: Provenance {
            source: tool.into(),
            created_ms,
        },
        fork_of: None,
        hints: Vec::new(),
        sealed: None,
    }
}

pub fn folder_address(key: [u8; 32], edition: EditionId) -> KnotAddress {
    KnotAddress {
        host: AddressHost::LogKey(key),
        path: FOLDER_PATH.into(),
        pin: Some(edition.0),
    }
}

pub fn pack_folder(
    operations: &[EditionOperation],
    folder: &Folder,
) -> Result<Vec<u8>, FolderError> {
    Ok(share_file::pack(operations, folder.records()?, LIMITS)?)
}

#[derive(Clone, Debug)]
pub struct OpenedFolder {
    pub key: [u8; 32],
    pub edition: Edition,
    pub folder: Folder,
    pub evidence: Vec<u8>,
    pub newer: Option<EditionId>,
}

pub(crate) struct Checked {
    pub key: [u8; 32],
    pub edition: Edition,
    pub blobs: share_file::Blobs,
    pub evidence: Vec<u8>,
    pub newer: Option<EditionId>,
}

impl Checked {
    pub(crate) fn opened(self, folder: Folder) -> OpenedFolder {
        OpenedFolder {
            key: self.key,
            edition: self.edition,
            folder,
            evidence: self.evidence,
            newer: self.newer,
        }
    }
}

pub(crate) fn check_file(
    address: &KnotAddress,
    file: &[u8],
    remembered: Option<&[u8]>,
) -> Result<Checked, FolderError> {
    let key = *address.log_key().ok_or(FolderError::Governed)?;
    let (operations, blobs) = share_file::unpack(file, LIMITS)?;
    let limits = EditionLimits::default();
    let chain = merge_evidence(&key, remembered, &encode_evidence(&operations), limits)?;
    let edition = match address.pin {
        Some(pin) => chain
            .get(&EditionId(pin))
            .ok_or(FolderError::PinNotInEvidence)?,
        None => chain.head(),
    };
    let supplied = blobs.first().map(|(hash, _)| *hash);
    let names = |edition: &Edition| {
        edition.body.kind == EditionKind::Share
            && matches!(edition.body.content, ContentRef::Manifest { root } if Some(root.0) == supplied)
    };
    if edition.body.kind != EditionKind::Share {
        return Err(FolderError::NotAFolder);
    }
    if !names(edition) {
        let older = address.pin.is_none() && chain.editions().iter().any(names);
        return Err(if older {
            FolderError::OlderThanKnown
        } else {
            FolderError::ContentMismatch
        });
    }
    let head = chain.head().id;
    Ok(Checked {
        key,
        newer: (head != edition.id).then_some(head),
        edition: edition.clone(),
        evidence: encode_evidence(chain.operations()),
        blobs,
    })
}

pub fn open_folder_file(
    address: &KnotAddress,
    file: &[u8],
    remembered: Option<&[u8]>,
) -> Result<OpenedFolder, FolderError> {
    let mut checked = check_file(address, file, remembered)?;
    if checked.edition.body.sealed.is_some() {
        return Err(FolderError::Sealed);
    }
    let folder = Folder::from_blobs(std::mem::take(&mut checked.blobs))?;
    Ok(checked.opened(folder))
}
