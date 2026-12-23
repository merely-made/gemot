use std::fmt;

use stickleback::edition::{Edition, EditionId};

use crate::address::KnotAddress;
use crate::clip::ClipError;
use crate::clip_file::{ClipFileError, MAX_CLIP_FILE_BYTES, OpenedClip, open_clip_file};
use crate::folder::{
    FOLDER_PATH, FolderError, MAX_FOLDER_FILE_BYTES, OpenedFolder, open_folder_file,
};

/// What a signed link's address says it opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedKind {
    Clip,
    Folder,
}

impl SharedKind {
    pub fn of(address: &KnotAddress) -> Self {
        if address.path == FOLDER_PATH {
            Self::Folder
        } else {
            Self::Clip
        }
    }

    pub fn noun(self) -> &'static str {
        match self {
            Self::Clip => "clip",
            Self::Folder => "folder",
        }
    }

    pub fn max_file_bytes(self) -> usize {
        match self {
            Self::Clip => MAX_CLIP_FILE_BYTES,
            Self::Folder => MAX_FOLDER_FILE_BYTES,
        }
    }
}

#[derive(Debug)]
pub enum SharedError {
    Clip(ClipFileError),
    Folder(FolderError),
}

impl SharedError {
    /// Whether the file itself is damaged or is some other kind of file.
    pub fn not_the_file(&self) -> bool {
        matches!(
            self,
            Self::Clip(ClipFileError::File(_)) | Self::Folder(FolderError::File(_))
        )
    }

    /// Whether the file is sound and locked, so a reader's secret is needed.
    pub fn sealed(&self) -> bool {
        matches!(
            self,
            Self::Clip(ClipFileError::Clip(ClipError::Sealed)) | Self::Folder(FolderError::Sealed)
        )
    }
}

impl fmt::Display for SharedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Clip(error) => error.fmt(f),
            Self::Folder(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for SharedError {}

/// A checked clip or folder, ready to show as one Markdown page.
#[derive(Clone, Debug)]
pub struct Shared {
    pub kind: SharedKind,
    pub key: [u8; 32],
    pub edition: Edition,
    pub title: Option<String>,
    pub source_url: Option<String>,
    pub selector: Option<String>,
    pub markdown: String,
    pub evidence: Vec<u8>,
    pub newer: Option<EditionId>,
}

impl From<OpenedClip> for Shared {
    fn from(opened: OpenedClip) -> Self {
        let clip = opened.frame.payload;
        Self {
            kind: SharedKind::Clip,
            key: opened.frame.key,
            edition: opened.frame.edition,
            title: clip.title,
            source_url: Some(clip.source_url),
            selector: clip.selector,
            markdown: clip.knot_body,
            evidence: opened.evidence,
            newer: opened.newer,
        }
    }
}

impl From<OpenedFolder> for Shared {
    fn from(opened: OpenedFolder) -> Self {
        let title = opened.folder.manifest().title.clone();
        Self {
            kind: SharedKind::Folder,
            key: opened.key,
            edition: opened.edition,
            title: Some(title).filter(|title| !title.trim().is_empty()),
            source_url: None,
            selector: None,
            markdown: opened.folder.reading(),
            evidence: opened.evidence,
            newer: opened.newer,
        }
    }
}

pub fn open_shared(
    address: &KnotAddress,
    file: &[u8],
    remembered: Option<&[u8]>,
) -> Result<Shared, SharedError> {
    match SharedKind::of(address) {
        SharedKind::Clip => open_clip_file(address, file, remembered)
            .map(Shared::from)
            .map_err(SharedError::Clip),
        SharedKind::Folder => open_folder_file(address, file, remembered)
            .map(Shared::from)
            .map_err(SharedError::Folder),
    }
}

/// Opens a file locked to named people with one reader's `share` secret.
#[cfg(feature = "named")]
pub fn open_shared_as(
    address: &KnotAddress,
    file: &[u8],
    reader: &[u8; 32],
    remembered: Option<&[u8]>,
) -> Result<Shared, SharedError> {
    match SharedKind::of(address) {
        SharedKind::Clip => crate::named::open_named_clip(address, file, reader, remembered)
            .map(Shared::from)
            .map_err(SharedError::Clip),
        SharedKind::Folder => crate::named::open_named_folder(address, file, reader, remembered)
            .map(Shared::from)
            .map_err(SharedError::Folder),
    }
}
