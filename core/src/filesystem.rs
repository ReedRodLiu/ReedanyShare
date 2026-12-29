use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::error::{CoreError, CoreResult};
use crate::state::{validate_relative_path, validate_sha256};
use crate::versioned::{fold_path, is_conflict_path, is_temp_name, sha256_bytes, SyncEndpoint};

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

fn unsafe_path(message: impl Into<String>) -> CoreError {
    CoreError::named("UnsafePathError", message)
}

fn concurrent_modification(message: impl Into<String>) -> CoreError {
    CoreError::named("ConcurrentModificationError", message)
}

fn endpoint_verification(message: impl Into<String>) -> CoreError {
    CoreError::named("EndpointVerificationError", message)
}

fn sync_error(message: impl Into<String>) -> CoreError {
    CoreError::named("SyncError", message)
}

#[cfg(not(windows))]
fn is_reparse(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(windows)]
fn is_reparse(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_type().is_symlink()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    dev: u64,
    ino: u64,
    kind: u32,
}

#[cfg(unix)]
fn identity_from_metadata(metadata: &fs::Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt;
    FileIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
        kind: metadata.mode() & (libc::S_IFMT as u32),
    }
}

#[cfg(unix)]
pub(crate) fn file_identity(path: &Path) -> CoreResult<FileIdentity> {
    let metadata = fs::symlink_metadata(path).map_err(CoreError::from)?;
    Ok(identity_from_metadata(&metadata))
}

#[cfg(unix)]
pub(crate) fn file_identity_of_file(file: &fs::File) -> CoreResult<FileIdentity> {
    let metadata = file.metadata().map_err(CoreError::from)?;
    Ok(identity_from_metadata(&metadata))
}

#[cfg(windows)]
mod win_file_identity {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time_low: u32,
        creation_time_high: u32,
        last_access_time_low: u32,
        last_access_time_high: u32,
        last_write_time_low: u32,
        last_write_time_high: u32,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(
            file: *mut c_void,
            information: *mut ByHandleFileInformation,
        ) -> i32;
    }

    pub fn query(file: &std::fs::File) -> std::io::Result<(u64, u64)> {
        let mut information = std::mem::MaybeUninit::<ByHandleFileInformation>::zeroed();
        let ok =
            unsafe { GetFileInformationByHandle(file.as_raw_handle(), information.as_mut_ptr()) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let information = unsafe { information.assume_init() };
        let dev = information.volume_serial_number as u64;
        let ino = ((information.file_index_high as u64) << 32) | information.file_index_low as u64;
        Ok((dev, ino))
    }
}

#[cfg(windows)]
fn identity_kind(metadata: &fs::Metadata) -> u32 {
    if metadata.is_dir() {
        1
    } else if metadata.is_file() {
        2
    } else {
        3
    }
}

#[cfg(windows)]
fn identity_from_open_file(file: &fs::File, metadata: &fs::Metadata) -> CoreResult<FileIdentity> {
    let (dev, ino) = win_file_identity::query(file).map_err(CoreError::from)?;
    Ok(FileIdentity {
        dev,
        ino,
        kind: identity_kind(metadata),
    })
}

#[cfg(windows)]
fn open_file_for_identity(path: &Path) -> CoreResult<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    fs::OpenOptions::new()
        .read(true)
        .share_mode(0x1 | 0x2 | 0x4)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(CoreError::from)
}

#[cfg(windows)]
pub(crate) fn file_identity(path: &Path) -> CoreResult<FileIdentity> {
    let file = open_file_for_identity(path)?;
    let metadata = file.metadata().map_err(CoreError::from)?;
    identity_from_open_file(&file, &metadata)
}

#[cfg(windows)]
pub(crate) fn file_identity_of_file(file: &fs::File) -> CoreResult<FileIdentity> {
    let metadata = file.metadata().map_err(CoreError::from)?;
    identity_from_open_file(file, &metadata)
}

#[cfg(not(any(unix, windows)))]
fn identity_kind(metadata: &fs::Metadata) -> u32 {
    if metadata.is_dir() {
        1
    } else if metadata.is_file() {
        2
    } else {
        3
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn file_identity(path: &Path) -> CoreResult<FileIdentity> {
    let metadata = fs::symlink_metadata(path).map_err(CoreError::from)?;
    Ok(FileIdentity {
        dev: 0,
        ino: 0,
        kind: identity_kind(&metadata),
    })
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn file_identity_of_file(file: &fs::File) -> CoreResult<FileIdentity> {
    let metadata = file.metadata().map_err(CoreError::from)?;
    Ok(FileIdentity {
        dev: 0,
        ino: 0,
        kind: identity_kind(&metadata),
    })
}

pub(crate) fn mtime_ns(metadata: &fs::Metadata) -> Option<i128> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        return Some(metadata.mtime() as i128 * 1_000_000_000 + metadata.mtime_nsec() as i128);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        return Some(metadata.last_write_time() as i128 * 100);
    }
    #[allow(unreachable_code)]
    {
        metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_nanos() as i128)
    }
}

fn open_readonly_without_following_reparse(path: &Path) -> CoreResult<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(file) => Ok(file),
            Err(error) => {
                let code = error.raw_os_error();
                if code == Some(libc::ELOOP) || code == Some(libc::EMLINK) {
                    return Err(unsafe_path("refusing to open a symlink or reparse point"));
                }
                Err(CoreError::from(error))
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let file = fs::OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x2 | 0x4)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(CoreError::from)?;
        let metadata = file.metadata().map_err(CoreError::from)?;
        if is_reparse(&metadata) {
            return Err(unsafe_path("refusing to open a symlink or reparse point"));
        }
        Ok(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(CoreError::from)
    }
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

fn expanduser(path: &Path) -> PathBuf {
    if let Some(text) = path.to_str() {
        if text == "~" {
            if let Some(home) = home_dir() {
                return home;
            }
        } else if let Some(rest) = text.strip_prefix("~/").or_else(|| {
            if cfg!(windows) {
                text.strip_prefix("~\\")
            } else {
                None
            }
        }) {
            if let Some(home) = home_dir() {
                return home.join(rest);
            }
        }
    }
    path.to_path_buf()
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

#[cfg(windows)]
fn normcase(path: &Path) -> String {
    path.to_string_lossy().replace('/', "\\").to_lowercase()
}

#[cfg(not(windows))]
fn normcase(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[derive(Debug, Clone)]
pub struct FilesystemEndpoint {
    root: PathBuf,
    identity: String,
    max_file_bytes: Option<u64>,
}

impl FilesystemEndpoint {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self::compose(root.as_ref(), None)
    }

    pub fn with_max_file_bytes(
        root: impl AsRef<Path>,
        max_file_bytes: Option<u64>,
    ) -> CoreResult<Self> {
        if max_file_bytes == Some(0) {
            return Err(CoreError::value(
                "max_file_bytes must be a positive integer",
            ));
        }
        Ok(Self::compose(root.as_ref(), max_file_bytes))
    }

    fn compose(root: &Path, max_file_bytes: Option<u64>) -> Self {
        let candidate = expanduser(root);
        let absolute = if candidate.is_absolute() {
            candidate
        } else {
            std::env::current_dir()
                .expect("current directory is unavailable")
                .join(candidate)
        };
        let normalized = lexical_normalize(&absolute);
        let identity = format!("filesystem:{}", normcase(&normalized));
        Self {
            root: normalized,
            identity,
            max_file_bytes,
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn max_file_bytes(&self) -> Option<u64> {
        self.max_file_bytes
    }

    fn target(&self, safe: &str) -> PathBuf {
        let mut target = self.root.clone();
        for part in safe.split('/') {
            target.push(part);
        }
        target
    }

    fn prepare_root(&self, create: bool) -> CoreResult<bool> {
        let mut chain: Vec<&Path> = self.root.ancestors().collect();
        chain.reverse();
        for directory in chain {
            let info = match fs::symlink_metadata(directory) {
                Ok(info) => info,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    if !create {
                        return Ok(false);
                    }
                    match fs::create_dir(directory) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(error) => return Err(CoreError::from(error)),
                    }
                    fs::symlink_metadata(directory).map_err(CoreError::from)?
                }
                Err(error) => return Err(CoreError::from(error)),
            };
            if is_reparse(&info) {
                return Err(unsafe_path(
                    "endpoint root or an ancestor is a reparse point",
                ));
            }
            if !info.is_dir() {
                return Err(unsafe_path("endpoint root path contains a non-directory"));
            }
        }
        Ok(true)
    }

    fn assert_parent_chain(&self, relative_path: &str, create: bool) -> CoreResult<()> {
        let safe = validate_relative_path(relative_path)?;
        self.prepare_root(create)?;
        let parts: Vec<&str> = safe.split('/').collect();
        let mut current = self.root.clone();
        for part in &parts[..parts.len() - 1] {
            current.push(part);
            let info = match fs::symlink_metadata(&current) {
                Ok(info) => info,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    if !create {
                        return Err(CoreError::not_found(safe));
                    }
                    match fs::create_dir(&current) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(error) => return Err(CoreError::from(error)),
                    }
                    fs::symlink_metadata(&current).map_err(CoreError::from)?
                }
                Err(error) => return Err(CoreError::from(error)),
            };
            if is_reparse(&info) {
                return Err(unsafe_path(
                    "refusing to traverse a symlink or reparse point",
                ));
            }
            if !info.is_dir() {
                return Err(unsafe_path("a parent path component is not a directory"));
            }
        }
        Ok(())
    }

    fn assert_directory(&self, directory: &Path) -> CoreResult<()> {
        let info = fs::symlink_metadata(directory).map_err(CoreError::from)?;
        if is_reparse(&info) || !info.is_dir() {
            return Err(unsafe_path(
                "refusing to enumerate a symlink or reparse directory",
            ));
        }
        Ok(())
    }

    fn assert_regular_file(&self, info: &fs::Metadata, relative_path: &str) -> CoreResult<()> {
        if is_reparse(info) || !info.is_file() {
            return Err(unsafe_path(format!(
                "refusing to read a non-regular or reparse file: {}",
                relative_path
            )));
        }
        Ok(())
    }

    fn hash_if_present(&self, relative_path: &str) -> CoreResult<Option<String>> {
        match self.read_bytes(relative_path) {
            Ok(payload) => Ok(Some(sha256_bytes(&payload))),
            Err(error) if error.python_name() == "FileNotFoundError" => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn cleanup_temporary(&self, temporary: &Path, relative_path: &str) {
        if self.assert_parent_chain(relative_path, false).is_err() {
            return;
        }
        let _ = fs::remove_file(temporary);
    }

    fn visit(&self, directory: &Path, prefix: &str, out: &mut Vec<String>) -> CoreResult<()> {
        self.assert_directory(directory)?;
        let read_dir = fs::read_dir(directory)
            .map_err(|_| sync_error("could not enumerate the local endpoint"))?;
        let mut entries = Vec::new();
        for entry in read_dir {
            match entry {
                Ok(entry) => entries.push(entry),
                Err(_) => return Err(sync_error("could not enumerate the local endpoint")),
            }
        }
        entries.sort_by(|left, right| {
            let left_name = left.file_name().to_string_lossy().into_owned();
            let right_name = right.file_name().to_string_lossy().into_owned();
            fold_path(&left_name).cmp(&fold_path(&right_name))
        });
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let item_stat = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(concurrent_modification(
                        "a directory entry changed during enumeration",
                    ));
                }
                Err(_) => return Err(sync_error("could not enumerate the local endpoint")),
            };
            if is_reparse(&item_stat) {
                continue;
            }
            if is_temp_name(&name) {
                continue;
            }
            let relative = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{}/{}", prefix, name)
            };
            let safe = validate_relative_path(&relative)?;
            if is_conflict_path(&safe)? {
                continue;
            }
            if item_stat.is_dir() {
                self.visit(&entry.path(), &safe, out)?;
            } else if item_stat.is_file() {
                if let Some(limit) = self.max_file_bytes {
                    if item_stat.len() > limit {
                        return Err(sync_error(
                            "local file exceeds the configured per-file limit",
                        ));
                    }
                }
                out.push(safe);
            }
        }
        Ok(())
    }
}

impl SyncEndpoint for FilesystemEndpoint {
    fn identity(&self) -> &str {
        &self.identity
    }

    fn root(&self) -> Option<&Path> {
        Some(&self.root)
    }

    fn list_files(&self) -> CoreResult<Vec<String>> {
        if !self.prepare_root(false)? {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        self.visit(&self.root, "", &mut out)?;
        out.sort();
        Ok(out)
    }

    fn read_bytes(&self, relative_path: &str) -> CoreResult<Vec<u8>> {
        let safe = validate_relative_path(relative_path)?;
        let target = self.target(&safe);
        self.assert_parent_chain(&safe, false)?;
        let before = match fs::symlink_metadata(&target) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(CoreError::not_found(safe));
            }
            Err(error) => return Err(CoreError::from(error)),
        };
        self.assert_regular_file(&before, &safe)?;
        let before_identity = file_identity(&target)?;
        let mut file = open_readonly_without_following_reparse(&target)?;
        let opened = file.metadata().map_err(CoreError::from)?;
        self.assert_regular_file(&opened, &safe)?;
        let opened_identity = file_identity_of_file(&file)?;
        if before_identity != opened_identity {
            return Err(concurrent_modification(
                "file changed before it could be read",
            ));
        }
        if let Some(limit) = self.max_file_bytes {
            if opened.len() > limit {
                return Err(sync_error(
                    "local file exceeds the configured per-file limit",
                ));
            }
        }
        let mut data = Vec::new();
        file.read_to_end(&mut data).map_err(CoreError::from)?;
        if let Some(limit) = self.max_file_bytes {
            if data.len() as u64 > limit {
                return Err(sync_error(
                    "local file exceeds the configured per-file limit",
                ));
            }
        }
        let after_open = file.metadata().map_err(CoreError::from)?;
        if opened_identity != file_identity_of_file(&file)?
            || opened.len() != after_open.len()
            || mtime_ns(&opened) != mtime_ns(&after_open)
        {
            return Err(concurrent_modification(
                "file changed while it was being read",
            ));
        }
        self.assert_parent_chain(&safe, false)?;
        let after_path = fs::symlink_metadata(&target).map_err(CoreError::from)?;
        self.assert_regular_file(&after_path, &safe)?;
        if opened_identity != file_identity(&target)? {
            return Err(concurrent_modification(
                "file path changed while it was being read",
            ));
        }
        Ok(data)
    }

    fn write_bytes(
        &mut self,
        relative_path: &str,
        data: &[u8],
        expected_sha256: Option<&str>,
    ) -> CoreResult<()> {
        let safe = validate_relative_path(relative_path)?;
        if let Some(limit) = self.max_file_bytes {
            if data.len() as u64 > limit {
                return Err(sync_error("file exceeds the configured per-file limit"));
            }
        }
        let expected = validate_sha256(expected_sha256)?;
        self.prepare_root(true)?;
        self.assert_parent_chain(&safe, true)?;
        let target = self.target(&safe);
        let actual = self.hash_if_present(&safe)?;
        if actual != expected {
            return Err(concurrent_modification(
                "destination changed since it was observed",
            ));
        }

        let parent = target.parent().unwrap_or(&self.root);
        let temporary = parent.join(format!(
            ".anyshare-sync-{}.tmp",
            uuid::Uuid::new_v4().simple()
        ));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(CoreError::from)?;
        let written: CoreResult<()> = (|| {
            file.write_all(data).map_err(CoreError::from)?;
            file.flush().map_err(CoreError::from)?;
            file.sync_all().map_err(CoreError::from)?;
            Ok(())
        })();
        drop(file);
        if let Err(error) = written {
            self.cleanup_temporary(&temporary, &safe);
            return Err(error);
        }

        let published: CoreResult<()> = (|| {
            self.assert_parent_chain(&safe, false)?;
            if self.hash_if_present(&safe)? != expected {
                return Err(concurrent_modification(
                    "destination changed while a copy was staged",
                ));
            }
            if expected.is_none() {
                match fs::hard_link(&temporary, &target) {
                    Ok(()) => {}
                    Err(error)
                        if error.kind() == std::io::ErrorKind::AlreadyExists
                            || error.raw_os_error() == Some(17)
                            || error.raw_os_error() == Some(80) =>
                    {
                        return Err(concurrent_modification(
                            "destination appeared before an add could be published",
                        ));
                    }
                    Err(_) => {
                        return Err(sync_error(
                            "filesystem does not support safe no-replace publication",
                        ));
                    }
                }
            } else {
                fs::rename(&temporary, &target).map_err(CoreError::from)?;
            }
            self.assert_parent_chain(&safe, false)?;
            let written_hash = self.hash_if_present(&safe)?;
            if written_hash != Some(sha256_bytes(data)) {
                return Err(endpoint_verification("published file hash did not match"));
            }
            Ok(())
        })();
        self.cleanup_temporary(&temporary, &safe);
        published
    }
}
