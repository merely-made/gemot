use std::fmt;

use stickleback::edition::{Edition, EditionId};

use crate::address::KnotAddress;
use crate::clip_file::{ClipFileError, MAX_CLIP_FILE_BYTES, open_clip_file};
use crate::folder::{FOLDER_PATH, FolderError, MAX_FOLDER_FILE_BYTES, open_folder_file};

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

pub fn open_shared(
    address: &KnotAddress,
    file: &[u8],
    remembered: Option<&[u8]>,
) -> Result<Shared, SharedError> {
    let kind = SharedKind::of(address);
    match kind {
        SharedKind::Clip => {
            let opened = open_clip_file(address, file, remembered).map_err(SharedError::Clip)?;
            let clip = opened.frame.payload;
            Ok(Shared {
                kind,
                key: opened.frame.key,
                edition: opened.frame.edition,
                title: clip.title,
                source_url: Some(clip.source_url),
                selector: clip.selector,
                markdown: clip.knot_body,
                evidence: opened.evidence,
                newer: opened.newer,
            })
        }
        SharedKind::Folder => {
            let opened =
                open_folder_file(address, file, remembered).map_err(SharedError::Folder)?;
            let title = opened.folder.manifest().title.clone();
            Ok(Shared {
                kind,
                key: opened.key,
                edition: opened.edition,
                title: Some(title).filter(|title| !title.trim().is_empty()),
                source_url: None,
                selector: None,
                markdown: opened.folder.reading(),
                evidence: opened.evidence,
                newer: opened.newer,
            })
        }
    }
}
