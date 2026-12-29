//! Password storage for the Rust core.
//!
//! Mirrors the Python target naming scheme. On Windows this uses the current
//! user's Windows Credential Manager (`CRED_TYPE_GENERIC`,
//! `CRED_PERSIST_LOCAL_MACHINE`) with the exact same target and UTF-8 blob
//! layout as `credentials.py`. On non-Windows platforms (where the Windows
//! vault is unavailable) an explicit owner-only file fallback is used under
//! the application-data directory. The fallback is documented as less
//! protected than the OS credential vault.

#[cfg(not(windows))]
use std::fs;
use std::path::PathBuf;

use crate::error::{CoreError, CoreResult};
use crate::versioned::sha256_bytes;

pub struct CredentialStore {
    target: String,
    directory: PathBuf,
    #[cfg(windows)]
    username: String,
}

impl CredentialStore {
    pub fn new(server_url: &str, username: &str) -> Self {
        let identity = format!("{server_url}\0{username}");
        Self {
            target: format!("AnyShareBidirSync:v1:{}", sha256_bytes(identity.as_bytes())),
            // Keep the fallback beside the core state directory, including
            // when ANYSHARE_CORE_DATA_DIR isolates a test or portable install.
            directory: crate::daemon::resolve_data_directory().join("credentials"),
            #[cfg(windows)]
            username: username.to_string(),
        }
    }

    pub fn with_directory(mut self, directory: PathBuf) -> Self {
        self.directory = directory;
        self
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn uses_os_vault() -> bool {
        cfg!(windows)
    }

    #[cfg(not(windows))]
    fn path(&self) -> PathBuf {
        self.directory.join(format!("{}.secret", self.target))
    }

    pub fn store_password(&self, password: &str) -> CoreResult<()> {
        if password.is_empty() {
            return Err(CoreError::value("password must not be empty"));
        }
        #[cfg(windows)]
        {
            let _ = &self.directory;
            windows_cred::store(&self.target, &self.username, password)
        }
        #[cfg(not(windows))]
        {
            fs::create_dir_all(&self.directory).map_err(CoreError::from)?;
            let path = self.path();
            let tmp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut options = fs::OpenOptions::new();
                options.write(true).create_new(true).mode(0o600);
                let mut file = options.open(&tmp).map_err(CoreError::from)?;
                file.write_all(password.as_bytes())
                    .map_err(CoreError::from)?;
                file.flush().map_err(CoreError::from)?;
                file.sync_all().map_err(CoreError::from)?;
            }
            if let Err(error) = fs::rename(&tmp, &path) {
                let _ = fs::remove_file(&tmp);
                return Err(error.into());
            }
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            Ok(())
        }
    }

    pub fn read_password(&self) -> CoreResult<Option<String>> {
        #[cfg(windows)]
        {
            let _ = &self.directory;
            windows_cred::read(&self.target)
        }
        #[cfg(not(windows))]
        {
            match fs::read_to_string(self.path()) {
                Ok(value) if !value.is_empty() => Ok(Some(value)),
                Ok(_) => Ok(None),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error.into()),
            }
        }
    }

    pub fn delete(&self) -> CoreResult<bool> {
        #[cfg(windows)]
        {
            let _ = &self.directory;
            windows_cred::delete(&self.target)
        }
        #[cfg(not(windows))]
        {
            match fs::remove_file(self.path()) {
                Ok(()) => Ok(true),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(error) => Err(error.into()),
            }
        }
    }
}

#[cfg(windows)]
mod windows_cred {
    //! Minimal Credential Manager FFI matching `credentials.py` field-for-field.
    use crate::error::{CoreError, CoreResult};
    use std::ffi::c_void;
    use std::io::Error as IoError;
    use std::ptr;

    const CRED_TYPE_GENERIC: u32 = 1;
    const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;
    const ERROR_NOT_FOUND: i32 = 1168;

    #[repr(C)]
    struct FileTime {
        low_date_time: u32,
        high_date_time: u32,
    }

    #[repr(C)]
    struct CredentialW {
        flags: u32,
        credential_type: u32,
        target_name: *mut u16,
        comment: *mut u16,
        last_written: FileTime,
        credential_blob_size: u32,
        credential_blob: *mut u8,
        persist: u32,
        attribute_count: u32,
        attributes: *mut c_void,
        target_alias: *mut u16,
        user_name: *mut u16,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
        fn CredReadW(
            target_name: *const u16,
            credential_type: u32,
            flags: u32,
            credential: *mut *mut CredentialW,
        ) -> i32;
        fn CredDeleteW(target_name: *const u16, credential_type: u32, flags: u32) -> i32;
        fn CredFree(buffer: *mut c_void);
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn os_error(operation: &str, error: IoError) -> CoreError {
        CoreError::os(format!("{operation} failed (OS error {})", error))
    }

    pub fn store(target: &str, username: &str, password: &str) -> CoreResult<()> {
        let mut target_w = wide(target);
        let mut comment_w = wide("AnyShare Bidir Sync user credential");
        let mut username_w = wide(username);
        let mut blob = password.as_bytes().to_vec();
        let credential = CredentialW {
            flags: 0,
            credential_type: CRED_TYPE_GENERIC,
            target_name: target_w.as_mut_ptr(),
            comment: comment_w.as_mut_ptr(),
            last_written: FileTime {
                low_date_time: 0,
                high_date_time: 0,
            },
            credential_blob_size: blob.len() as u32,
            credential_blob: blob.as_mut_ptr(),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: ptr::null_mut(),
            target_alias: ptr::null_mut(),
            user_name: username_w.as_mut_ptr(),
        };
        // SAFETY: all pointers reference live, NUL-terminated UTF-16 or byte
        // buffers for the duration of the synchronous Win32 call.
        let ok = unsafe { CredWriteW(&credential, 0) };
        blob.fill(0);
        if ok == 0 {
            return Err(os_error(
                "Credential Manager write",
                IoError::last_os_error(),
            ));
        }
        Ok(())
    }

    pub fn read(target: &str) -> CoreResult<Option<String>> {
        let target_w = wide(target);
        let mut raw: *mut CredentialW = ptr::null_mut();
        // SAFETY: target_w is NUL-terminated; CredReadW writes an allocated
        // credential pointer which must be released with CredFree.
        let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut raw) };
        if ok == 0 {
            let error = IoError::last_os_error();
            if error.raw_os_error() == Some(ERROR_NOT_FOUND) {
                return Ok(None);
            }
            return Err(os_error("Credential Manager read", error));
        }
        if raw.is_null() {
            return Ok(None);
        }
        // SAFETY: raw is non-null and allocated by CredReadW; copied before free.
        let result = unsafe {
            let credential = &*raw;
            let bytes =
                if credential.credential_blob.is_null() || credential.credential_blob_size == 0 {
                    &[][..]
                } else {
                    std::slice::from_raw_parts(
                        credential.credential_blob,
                        credential.credential_blob_size as usize,
                    )
                };
            String::from_utf8(bytes.to_vec())
        };
        // SAFETY: raw came from CredReadW and is freed exactly once.
        unsafe { CredFree(raw as *mut c_void) };
        match result {
            Ok(value) if !value.is_empty() => Ok(Some(value)),
            Ok(_) => Ok(None),
            Err(_) => Err(CoreError::value(
                "stored Windows credential contains invalid UTF-8",
            )),
        }
    }

    pub fn delete(target: &str) -> CoreResult<bool> {
        let target_w = wide(target);
        // SAFETY: target_w is NUL-terminated for the duration of the call.
        let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let error = IoError::last_os_error();
            if error.raw_os_error() == Some(ERROR_NOT_FOUND) {
                return Ok(false);
            }
            return Err(os_error("Credential Manager delete", error));
        }
        Ok(true)
    }
}
