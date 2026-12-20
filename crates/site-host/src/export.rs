use crate::{PublishedSnapshotV1, SiteFormat};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Component, Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MicronExportReceipt {
    pub output_dir: PathBuf,
    pub page_count: usize,
    pub snapshot_digest: [u8; 32],
}

pub fn export_micron_snapshot(
    snapshot: &PublishedSnapshotV1,
    output_dir: &Path,
) -> Result<MicronExportReceipt, String> {
    snapshot.validate()?;
    if snapshot.format != SiteFormat::Micron {
        return Err("Static NomadNet export requires a Micron snapshot".into());
    }
    let encoded = snapshot.encode()?;
    let digest = snapshot.digest()?;
    let destination = checked_destination(output_dir)?;

    fs::create_dir(&destination).map_err(|error| {
        format!(
            "Could not create fresh export directory {}: {error}",
            destination.display()
        )
    })?;

    let result = (|| {
        let pages_dir = destination.join("pages");
        fs::create_dir(&pages_dir).map_err(|error| error.to_string())?;
        write_new_file(&destination.join("snapshot.json"), &encoded)?;
        for page in snapshot.pages.values() {
            write_new_file(&pages_dir.join(&page.metadata.path), &page.source)?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_dir_all(&destination);
        return Err(error);
    }

    Ok(MicronExportReceipt {
        output_dir: destination,
        page_count: snapshot.pages.len(),
        snapshot_digest: digest,
    })
}

pub(crate) fn checked_destination(path: &Path) -> Result<PathBuf, String> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| error.to_string())?
            .join(path)
    };
    let mut current = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => {
                current.push(prefix.as_os_str());
                continue;
            },
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {},
            Component::ParentDir => {
                return Err("Export path must not contain parent-directory components".into());
            },
            Component::Normal(part) => current.push(part),
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(format!(
                    "Export path must not pass through symlink {}",
                    current.display()
                ));
            },
            Ok(metadata) if current != absolute && !metadata.is_dir() => {
                return Err(format!(
                    "Export parent {} is not a directory",
                    current.display()
                ));
            },
            Ok(_) => {},
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if current != absolute {
                    return Err(format!(
                        "Export parent {} does not exist",
                        current.display()
                    ));
                }
            },
            Err(error) => return Err(error.to_string()),
        }
    }
    if absolute.file_name().is_none() {
        return Err("Export destination must name a new directory".into());
    }
    Ok(absolute)
}

pub(crate) fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| error.to_string())?;
    file.write_all(bytes).map_err(|error| error.to_string())?;
    file.sync_all().map_err(|error| error.to_string())
}
