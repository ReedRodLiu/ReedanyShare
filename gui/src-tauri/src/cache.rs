//! Shell-persisted last-known catalog snapshot.
//!
//! This is presentation-only durable data (contract v1 §7): when the core
//! daemon is absent, the token is invalid, or the connection has been lost,
//! the GUI shows the last catalog it rendered together with its `saved_at`
//! watermark. It never mutates the sync root and is never treated as business
//! state.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyshare_core::contract::{CatalogConflict, CatalogEntry};
use serde::{Deserialize, Serialize};

pub const CACHE_SCHEMA: &str = "anyshare.gui.cache.v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedCatalog {
    pub schema: String,
    /// Unix epoch seconds when this catalog projection was last confirmed
    /// against a live core snapshot or event stream.
    pub saved_at: u64,
    pub last_event_id: u64,
    pub sync_root: String,
    pub entries: Vec<CatalogEntry>,
    pub conflicts: Vec<CatalogConflict>,
}

impl CachedCatalog {
    pub fn new(
        saved_at: u64,
        last_event_id: u64,
        sync_root: impl Into<String>,
        entries: Vec<CatalogEntry>,
        conflicts: Vec<CatalogConflict>,
    ) -> Self {
        Self {
            schema: CACHE_SCHEMA.to_string(),
            saved_at,
            last_event_id,
            sync_root: sync_root.into(),
            entries,
            conflicts,
        }
    }
}

/// Load the cached catalog, ignoring a missing, corrupt, or mismatched file.
pub fn load_cache(path: &Path) -> Option<CachedCatalog> {
    let raw = fs::read(path).ok()?;
    let cache: CachedCatalog = serde_json::from_slice(&raw).ok()?;
    if cache.schema != CACHE_SCHEMA {
        return None;
    }
    Some(cache)
}

/// Persist the cache atomically (best-effort temporary file + rename).
pub fn save_cache(path: &Path, cache: &CachedCatalog) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let bytes = serde_json::to_vec_pretty(cache)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let tmp = tmp_path(path);
    fs::write(&tmp, bytes)?;
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(&tmp);
            Err(error)
        }
    }
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_else(|| "catalog-cache.json".into());
    name.push(".tmp");
    path.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyshare_core::contract::EntryState;

    fn sample_entry(path: &str, state: EntryState) -> CatalogEntry {
        CatalogEntry {
            path: path.to_string(),
            relative_path: path.to_string(),
            state,
            size: 12,
            record_id: "rec-1".into(),
            pinned: false,
            mtime: 1,
            parent_record_id: None,
            sha256: "abc".into(),
            record_name: "r".into(),
            content_name: "c".into(),
        }
    }

    #[test]
    fn round_trips_cache_and_watermark() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("catalog-cache.json");
        let cache = CachedCatalog::new(
            1_700_000_000,
            9,
            "/sync/root",
            vec![sample_entry("docs/a.txt", EntryState::Downloaded)],
            vec![CatalogConflict {
                relative_path: "docs/b.txt".into(),
                head_record_ids: vec!["r1".into(), "r2".into()],
            }],
        );
        save_cache(&path, &cache).unwrap();
        let loaded = load_cache(&path).expect("cache loads");
        assert_eq!(loaded, cache);
        assert_eq!(loaded.saved_at, 1_700_000_000);
        assert_eq!(loaded.last_event_id, 9);
    }

    #[test]
    fn missing_corrupt_or_mismatched_cache_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog-cache.json");
        assert!(load_cache(&path).is_none());

        fs::write(&path, b"{not json").unwrap();
        assert!(load_cache(&path).is_none());

        let mut cache = CachedCatalog::new(1, 1, "/root", Vec::new(), Vec::new());
        cache.schema = "other.schema.v9".into();
        save_cache(&path, &cache).unwrap();
        assert!(load_cache(&path).is_none());
    }
}
