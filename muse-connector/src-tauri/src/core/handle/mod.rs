#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::*;
#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::*;

/// Transient in-memory directory identity used to deduplicate folder grants
/// according to the host filesystem's actual object identity rather than path casing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct DirectoryId {
    volume: u64,
    object: u64,
}

pub(crate) fn directory_id(path: &std::path::Path) -> Result<DirectoryId, Error> {
    identify(&open_directory(path)?)
}

pub(crate) fn open_directory(path: &std::path::Path) -> Result<std::fs::File, Error> {
    let target = super::path_guard::Resolved {
        root: std::fs::canonicalize(path)?,
        path: path.into(),
        requested_root: path.into(),
        requested_relative: Default::default(),
        reject_reparse: true,
    };
    #[cfg(unix)]
    let file = unix::open_root(&target)?;
    #[cfg(windows)]
    let file = windows::open_root(&target, 0)?;
    Ok(file)
}

/// Identity of an already-open file (Unix dev+inode, Windows volume+file
/// index), for comparing objects regardless of the path used to reach them
/// (e.g. hard links). Same representation as `DirectoryId`.
pub(crate) fn file_identity(file: &std::fs::File) -> Option<DirectoryId> {
    identify(file).ok()
}

/// Number of hard links to an already-open file, when the platform
/// reports it (Unix `nlink`, Windows `nNumberOfLinks`).
pub(crate) fn link_count(file: &std::fs::File) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        file.metadata().ok().map(|meta| meta.nlink())
    }
    #[cfg(windows)]
    {
        windows::link_count(file).ok()
    }
}

fn identify(file: &std::fs::File) -> Result<DirectoryId, Error> {
    #[cfg(unix)]
    let (volume, object) = {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        (meta.dev(), meta.ino())
    };
    #[cfg(windows)]
    let (volume, object) = windows::file_id(file)?;
    Ok(DirectoryId { volume, object })
}
