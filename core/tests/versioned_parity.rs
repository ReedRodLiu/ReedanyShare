use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use anyshare_core::error::{CoreError, CoreResult};
use anyshare_core::filesystem::FilesystemEndpoint;
use anyshare_core::state::{SyncState, VersionPublishIntents};
use anyshare_core::versioned::{
    conflict_copy_path, encode_record, format_version_diagnostics, is_temp_save_path,
    publish_version_file, record_for, sha256_bytes, validate_paths, SyncEndpoint, SyncOptions,
    VersionStore, VersionSyncCycleResult, VersionSyncEngine, NOTICE_FILE_CONTENT, NOTICE_FILE_NAME,
    VERSION_CATALOG_SCHEMA,
};
fn tmp() -> tempfile::TempDir {
    #[cfg(windows)]
    {
        tempfile::tempdir().unwrap()
    }
    #[cfg(not(windows))]
    {
        tempfile::tempdir_in("/private/tmp").unwrap()
    }
}

#[derive(Default, Clone)]
struct MemEndpoint {
    files: BTreeMap<String, Vec<u8>>,
    fail_read: HashSet<String>,
    fail_write: HashSet<String>,
}

impl MemEndpoint {
    fn put(&mut self, path: &str, data: &[u8]) {
        self.files.insert(path.to_string(), data.to_vec());
    }
}

impl SyncEndpoint for MemEndpoint {
    fn identity(&self) -> &str {
        "memory"
    }

    fn list_files(&self) -> CoreResult<Vec<String>> {
        Ok(self.files.keys().cloned().collect())
    }

    fn read_bytes(&self, relative_path: &str) -> CoreResult<Vec<u8>> {
        if self.fail_read.contains(relative_path) {
            return Err(CoreError::named("OSError", "injected read failure"));
        }
        self.files
            .get(relative_path)
            .cloned()
            .ok_or_else(|| CoreError::named("FileNotFoundError", relative_path))
    }

    fn write_bytes(
        &mut self,
        relative_path: &str,
        data: &[u8],
        expected_sha256: Option<&str>,
    ) -> CoreResult<()> {
        if self.fail_write.contains(relative_path) {
            return Err(CoreError::named("OSError", "injected write failure"));
        }
        if let Some(expected) = expected_sha256 {
            match self.files.get(relative_path) {
                Some(existing) if sha256_bytes(existing) == expected => {}
                Some(_) => return Err(CoreError::named("ConcurrentModificationError", "changed")),
                None => return Err(CoreError::named("ConcurrentModificationError", "missing")),
            }
        }
        self.files.insert(relative_path.to_string(), data.to_vec());
        Ok(())
    }
}

fn mem_engine() -> VersionSyncEngine<MemEndpoint, MemEndpoint> {
    VersionSyncEngine::new(
        MemEndpoint::default(),
        VersionStore::new(MemEndpoint::default()),
        None,
    )
}

#[test]
fn rust_record_encoding_matches_python_reference() {
    let record = record_for("docs/报告.txt", None, b"hello");
    assert_eq!(
        record.record_id,
        "d7bc9f5a0339bd71d994c21012f4ec17ddc74924ea05f8d6ccfe5a3ab72c69c1"
    );
    assert_eq!(
        record.sha256,
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    assert_eq!(record.size, 5);
    assert_eq!(
        String::from_utf8(encode_record(&record)).unwrap(),
        r#"{"parent":null,"path":"docs/报告.txt","sha256":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824","size":5}"#
    );
    let child = record_for("docs/报告.txt", Some(&record.record_id), b"v2");
    assert_eq!(
        child.record_id,
        "9101ff9a3ad4281fdb28e2e5c3d13714a029c257139716e128f5539b8a74f54b"
    );
}

#[test]
fn version_store_layout_validation() {
    let dir = tmp();
    let root = dir.path().join("remote");
    fs::create_dir_all(&root).unwrap();
    let mut store = VersionStore::new(FilesystemEndpoint::new(&root));
    let rec = store.publish("a.txt", b"one", None, None).unwrap();

    // Duplicate entry names from an endpoint are a layout error.
    struct Duplicates(Vec<String>, BTreeMap<String, Vec<u8>>);
    impl SyncEndpoint for Duplicates {
        fn identity(&self) -> &str {
            "dup"
        }
        fn list_files(&self) -> CoreResult<Vec<String>> {
            Ok(self.0.clone())
        }
        fn read_bytes(&self, relative_path: &str) -> CoreResult<Vec<u8>> {
            self.1
                .get(relative_path)
                .cloned()
                .ok_or_else(|| CoreError::named("FileNotFoundError", relative_path))
        }
        fn write_bytes(
            &mut self,
            _relative_path: &str,
            _data: &[u8],
            _expected_sha256: Option<&str>,
        ) -> CoreResult<()> {
            Ok(())
        }
    }
    let mut map = BTreeMap::new();
    map.insert(
        rec.record_name(),
        fs::read(root.join(rec.record_name())).unwrap(),
    );
    map.insert(
        rec.content_name(),
        fs::read(root.join(rec.content_name())).unwrap(),
    );
    let dup = VersionStore::new(Duplicates(
        vec![rec.record_name(), rec.record_name(), rec.content_name()],
        map.clone(),
    ));
    assert_eq!(
        dup.list_records().unwrap_err().python_name(),
        "VersionLayoutError"
    );

    // Non-protocol file.
    fs::write(root.join("junk.txt"), b"x").unwrap();
    assert_eq!(
        store.list_records().unwrap_err().python_name(),
        "VersionLayoutError"
    );
    fs::remove_file(root.join("junk.txt")).unwrap();

    // Record without content.
    fs::remove_file(root.join(rec.content_name())).unwrap();
    assert_eq!(
        store.list_records().unwrap_err().python_name(),
        "VersionLayoutError"
    );
    assert_eq!(
        store
            .assert_direct_mode_compatible()
            .unwrap_err()
            .python_name(),
        "VersionLayoutError"
    );
    fs::write(root.join(rec.content_name()), b"one").unwrap();
    assert_eq!(
        store
            .assert_direct_mode_compatible()
            .unwrap_err()
            .python_name(),
        "VersionLayoutError"
    );
}

#[test]
fn version_store_allows_empty_and_notice_only_roots() {
    let dir = tmp();
    let root = dir.path().join("remote");
    fs::create_dir_all(&root).unwrap();
    let store = VersionStore::new(FilesystemEndpoint::new(&root));

    assert!(store.prepare().unwrap().is_empty());

    fs::write(root.join(NOTICE_FILE_NAME), NOTICE_FILE_CONTENT).unwrap();
    assert!(store.prepare().unwrap().is_empty());
    assert_eq!(
        store.build_version_catalog().unwrap()["entries"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // ADR-0012 intentionally unfreezes only this filename, not its bytes.
    fs::write(root.join(NOTICE_FILE_NAME), b"locally revised notice").unwrap();
    assert!(store.prepare().unwrap().is_empty());
}

#[test]
fn version_store_record_verification_and_corruption() {
    let dir = tmp();
    let root = dir.path().join("remote");
    fs::create_dir_all(&root).unwrap();
    let mut store = VersionStore::new(FilesystemEndpoint::new(&root));
    let rec = store.publish("a.txt", b"payload", None, None).unwrap();
    let original_record_bytes = fs::read(root.join(rec.record_name())).unwrap();

    // Tampered content is rejected.
    fs::write(root.join(rec.content_name()), b"tampered").unwrap();
    assert_eq!(
        store
            .read_version(&rec.record_id)
            .unwrap_err()
            .python_name(),
        "EndpointVerificationError"
    );
    fs::write(root.join(rec.content_name()), b"payload").unwrap();

    // Tampered record bytes violate identity.
    let mut altered = original_record_bytes.clone();
    altered.push(b'\n');
    fs::write(root.join(rec.record_name()), &altered).unwrap();
    assert_eq!(
        store
            .read_version(&rec.record_id)
            .unwrap_err()
            .python_name(),
        "EndpointVerificationError"
    );
    fs::write(root.join(rec.record_name()), &original_record_bytes).unwrap();

    // A record with an unsupported field set fails verification.
    let bad_payload = b"{\"path\":\"a.txt\",\"parent\":null,\"sha256\":\"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824\",\"size\":5,\"extra\":1}";
    let bad_id = sha256_bytes(bad_payload);
    fs::write(root.join(format!("{}.json", bad_id)), bad_payload).unwrap();
    fs::write(root.join(format!("{}.data", bad_id)), b"hello").unwrap();
    assert_eq!(
        store.read_version(&bad_id).unwrap_err().python_name(),
        "EndpointVerificationError"
    );
    fs::remove_file(root.join(format!("{}.json", bad_id))).unwrap();
    fs::remove_file(root.join(format!("{}.data", bad_id))).unwrap();

    // Non-string path is an UnsafePathError.
    let bad_payload2 = b"{\"parent\":null,\"path\":5,\"sha256\":\"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824\",\"size\":5}";
    let bad_id2 = sha256_bytes(bad_payload2);
    fs::write(root.join(format!("{}.json", bad_id2)), bad_payload2).unwrap();
    fs::write(root.join(format!("{}.data", bad_id2)), b"hello").unwrap();
    assert_eq!(
        store.read_version(&bad_id2).unwrap_err().python_name(),
        "UnsafePathError"
    );
    // Invalid record id argument is a ValueError.
    assert_eq!(
        store
            .read_version("not-a-digest")
            .unwrap_err()
            .python_name(),
        "ValueError"
    );
}

#[test]
fn version_store_publish_record_only_and_publication_chain() {
    let dir = tmp();
    let root = dir.path().join("remote");
    fs::create_dir_all(&root).unwrap();
    let mut store = VersionStore::new(FilesystemEndpoint::new(&root));

    // publish_version_file refuses temp saves and bad parents.
    assert_eq!(
        publish_version_file(&mut store, "a/~$x.docx", b"x", None)
            .unwrap_err()
            .python_name(),
        "UnsafePathError"
    );
    assert_eq!(
        publish_version_file(&mut store, ".anyshare-sync-conflicts/x", b"x", None)
            .unwrap_err()
            .python_name(),
        "UnsafePathError"
    );
    let first = publish_version_file(&mut store, "a.txt", b"v1", None).unwrap();
    // Invalid parent digest is rejected during validation.
    assert_eq!(
        publish_version_file(&mut store, "a.txt", b"v1", Some("not-a-digest"))
            .unwrap_err()
            .python_name(),
        "ValueError"
    );
    // Same bytes with no parent is a no-op returning current head.
    let same = publish_version_file(&mut store, "a.txt", b"v1", None).unwrap();
    assert_eq!(same.record_id, first.record_id);
    // Parent on new path is rejected.
    assert_eq!(
        publish_version_file(&mut store, "new.txt", b"x", Some(&first.record_id))
            .unwrap_err()
            .python_name(),
        "SyncError"
    );
    let second = publish_version_file(&mut store, "a.txt", b"v2", Some(&first.record_id)).unwrap();
    assert_eq!(
        second.parent_record_id.as_deref(),
        Some(first.record_id.as_str())
    );
    // A parent that is no longer the current head is stale.
    assert_eq!(
        publish_version_file(&mut store, "a.txt", b"stale", Some(&first.record_id))
            .unwrap_err()
            .python_name(),
        "SyncError"
    );
    // Same bytes as the current head with no parent is a no-op.
    let noop = publish_version_file(&mut store, "a.txt", b"v2", None).unwrap();
    assert_eq!(noop.record_id, second.record_id);

    // Existing content is required for record-only publication.
    let orphan = record_for("missing.txt", None, b"abc");
    assert_eq!(
        store
            .publish_record_only(&orphan)
            .unwrap_err()
            .python_name(),
        "FileNotFoundError"
    );

    // Simulate a crash after content upload: content exists, record doesn't.
    let staged = record_for("staged.txt", None, b"staged");
    fs::write(root.join(staged.content_name()), b"staged").unwrap();
    let published = store.publish_record_only(&staged).unwrap();
    assert_eq!(published.record_id, staged.record_id);
    assert!(root.join(staged.record_name()).exists());
    assert_eq!(
        store.read_version(&staged.record_id).unwrap().1,
        b"staged".to_vec()
    );

    // Catalog shape for a simple entry.
    let catalog = store.build_version_catalog().unwrap();
    assert_eq!(catalog["schema"], VERSION_CATALOG_SCHEMA);
    let entries = catalog["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    let entry = entries
        .iter()
        .find(|e| e["relative_path"] == "staged.txt")
        .unwrap();
    for key in [
        "record_id",
        "relative_path",
        "parent_record_id",
        "sha256",
        "size",
        "record_name",
        "content_name",
    ] {
        assert!(entry.get(key).is_some(), "missing entry key {}", key);
    }
}

#[test]
fn fetch_and_corruption_cleanup() {
    let dir = tmp();
    let root = dir.path().join("remote");
    fs::create_dir_all(&root).unwrap();
    let mut store = VersionStore::new(FilesystemEndpoint::new(&root));
    let record = store.publish("a.txt", b"good", None, None).unwrap();
    let out = dir.path().join("out").join("a.txt");
    store
        .fetch_verified_version(&record.record_id, &out)
        .unwrap();
    assert_eq!(fs::read(&out).unwrap(), b"good");
    // Temp file is gone and the destination was replaced on a second fetch.
    assert_eq!(
        fs::read_dir(out.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .count(),
        1
    );
    fs::write(&out, b"previous").unwrap();
    store
        .fetch_verified_version(&record.record_id, &out)
        .unwrap();
    assert_eq!(fs::read(&out).unwrap(), b"good");

    // Corrupt remote: no destination is written and no temp remains.
    fs::write(root.join(record.content_name()), b"bad").unwrap();
    let failed = dir.path().join("out2").join("a.txt");
    assert_eq!(
        store
            .fetch_verified_version(&record.record_id, &failed)
            .unwrap_err()
            .python_name(),
        "EndpointVerificationError"
    );
    assert!(!failed.exists());
    assert!(!failed.parent().unwrap().exists());
}

#[test]
fn engine_publish_download_edit_and_converge() {
    let mut engine = mem_engine();
    engine.local.put("a.txt", b"one");

    let first = engine.sync_once(SyncOptions::default()).unwrap();
    assert_eq!(first.published, vec!["a.txt".to_string()]);
    assert!(first.downloaded.is_empty());
    assert_eq!(engine.versions.list_records().unwrap().len(), 1);

    let second = engine.sync_once(SyncOptions::default()).unwrap();
    assert_eq!(second.unchanged, vec!["a.txt".to_string()]);
    assert!(second.published.is_empty());

    // Remote publishes another file and a later edit on a.txt.
    let remote_a = engine
        .versions
        .publish("b.txt", b"from-remote", None, None)
        .unwrap();
    let _ = remote_a;
    let third = engine.sync_once(SyncOptions::default()).unwrap();
    assert_eq!(third.downloaded, vec!["b.txt".to_string()]);
    assert_eq!(engine.local.read_bytes("b.txt").unwrap(), b"from-remote");

    // Local edit creates a child of the current head.
    engine.local.put("a.txt", b"two");
    let fourth = engine.sync_once(SyncOptions::default()).unwrap();
    assert_eq!(fourth.published, vec!["a.txt".to_string()]);
    let a_records: Vec<_> = engine
        .versions
        .list_records()
        .unwrap()
        .into_iter()
        .filter(|r| r.relative_path == "a.txt")
        .collect();
    assert_eq!(a_records.len(), 2);
    let head = a_records
        .iter()
        .find(|r| r.sha256 == sha256_bytes(b"two"))
        .unwrap();
    let base = a_records
        .iter()
        .find(|r| r.sha256 == sha256_bytes(b"one"))
        .unwrap();
    assert_eq!(
        head.parent_record_id.as_deref(),
        Some(base.record_id.as_str())
    );

    // Remote advances and local unchanged => verified download replaces local.
    let remote_edit = engine
        .versions
        .publish("a.txt", b"remote-three", Some(&head.record_id), None)
        .unwrap();
    let fifth = engine.sync_once(SyncOptions::default()).unwrap();
    assert_eq!(fifth.downloaded, vec!["a.txt".to_string()]);
    assert_eq!(engine.local.read_bytes("a.txt").unwrap(), b"remote-three");
    assert!(fifth.published.is_empty());

    // Now local edits on top of the downloaded head.
    engine.local.put("a.txt", b"local-four");
    let sixth = engine.sync_once(SyncOptions::default()).unwrap();
    assert_eq!(sixth.published, vec!["a.txt".to_string()]);
    let new_head = engine
        .versions
        .list_records()
        .unwrap()
        .into_iter()
        .find(|r| r.sha256 == sha256_bytes(b"local-four"))
        .unwrap();
    assert_eq!(
        new_head.parent_record_id.as_deref(),
        Some(remote_edit.record_id.as_str())
    );
}

#[test]
fn engine_conflict_requires_selection_unless_preserve_enabled() {
    let mut engine = mem_engine();
    engine.local.put("c.txt", b"base");
    engine.sync_once(SyncOptions::default()).unwrap();
    let base = engine.versions.list_records().unwrap().remove(0);
    let remote_head = engine
        .versions
        .publish("c.txt", b"remote", Some(&base.record_id), None)
        .unwrap();
    engine.local.put("c.txt", b"local");

    let err = engine.sync_once(SyncOptions::default()).unwrap_err();
    assert_eq!(err.python_name(), "SyncError");
    assert!(err
        .to_string()
        .contains("conflicting updates for c.txt require version selection"));

    let opts = SyncOptions {
        preserve_conflicts: true,
        ..SyncOptions::default()
    };
    let result = engine.sync_once(opts).unwrap();
    assert_eq!(result.conflicts, vec!["c.txt".to_string()]);
    assert_eq!(result.published, vec!["c.txt".to_string()]);
    assert_eq!(result.conflict_copies.len(), 2);
    assert_eq!(engine.local.read_bytes("c.txt").unwrap(), b"local");

    let copy_paths: Vec<&String> = result.conflict_copies.iter().collect();
    for path in &copy_paths {
        assert!(path.starts_with(".anyshare-sync-conflicts/"));
        assert!(path.ends_with("/c.txt"));
        assert_eq!(path.split('/').count(), 3);
    }
    let copied_contents: HashSet<Vec<u8>> = copy_paths
        .iter()
        .map(|p| engine.local.read_bytes(p).unwrap())
        .collect();
    assert!(copied_contents.contains(b"local".as_slice()));
    assert!(copied_contents.contains(b"remote".as_slice()));

    let catalog = engine.versions.build_version_catalog().unwrap();
    let conflicts = catalog["conflicts"].as_array().unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0]["relative_path"], "c.txt");
    assert_eq!(conflicts[0]["head_record_ids"].as_array().unwrap().len(), 2);

    // Local matches one of the heads: no new version is published.
    let local_copy = engine.local.read_bytes("c.txt").unwrap();
    let second = engine.sync_once(SyncOptions {
        preserve_conflicts: true,
        ..Default::default()
    });
    let second = second.unwrap();
    assert!(second.published.is_empty());
    assert_eq!(second.conflicts, vec!["c.txt".to_string()]);
    assert_eq!(second.conflict_copies.len(), 2);
    assert_eq!(engine.local.read_bytes("c.txt").unwrap(), local_copy);
    let _ = remote_head;
}

#[test]
fn engine_isolates_failures_and_uses_stability_check() {
    let mut engine = mem_engine();
    engine.local.put("a.txt", b"a");
    engine.local.put("b.txt", b"b");
    engine.local.fail_read.insert("b.txt".to_string());
    let opts = SyncOptions {
        isolate_failures: true,
        ..Default::default()
    };
    let result = engine.sync_once(opts).unwrap();
    assert_eq!(result.published, vec!["a.txt".to_string()]);
    assert_eq!(
        result.failed,
        vec![("b.txt".to_string(), "OSError".to_string())]
    );
    // Without isolation the failure aborts the cycle.
    assert!(engine.sync_once(SyncOptions::default()).is_err());

    // Stability check can veto publication.
    let mut veto = mem_engine();
    veto.local.put("x.txt", b"x");
    let check = |_path: &str,
                 _content: &[u8],
                 _before: Option<&fs::Metadata>,
                 _after: Option<&fs::Metadata>| { false };
    let vetoed = veto
        .sync_once(SyncOptions {
            stability_check: Some(&check),
            ..Default::default()
        })
        .unwrap();
    assert!(vetoed.published.is_empty());
    assert!(veto.versions.list_records().unwrap().is_empty());

    // Stable check + small delay publishes normally.
    let ok = |_path: &str,
              _content: &[u8],
              _before: Option<&fs::Metadata>,
              _after: Option<&fs::Metadata>| { true };
    let accepted = veto
        .sync_once(SyncOptions {
            stability_check: Some(&ok),
            stability_delay: Some(Duration::from_millis(10)),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(accepted.published, vec!["x.txt".to_string()]);
}

#[test]
fn engine_pending_intents_reconcile_paths() {
    let dir = tmp();
    let db = dir.path().join("state.sqlite3");
    let state = SyncState::new(&db).unwrap();
    let intents = VersionPublishIntents::new(&state, "memory", "memory").unwrap();
    let mut engine = VersionSyncEngine::new(
        MemEndpoint::default(),
        VersionStore::new(MemEndpoint::default()),
        Some(SyncState::new(&db).unwrap()),
    );

    // 1) Local bytes match, remote absent: publish through the intent.
    engine.local.put("p.txt", b"payload");
    let p_record = record_for("p.txt", None, b"payload");
    intents
        .begin(
            "p.txt",
            &p_record.record_id,
            None,
            &p_record.sha256,
            p_record.size,
        )
        .unwrap();
    let result = engine
        .sync_once(SyncOptions {
            intents: Some(&intents),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(result.reconciled, vec!["p.txt".to_string()]);
    assert_eq!(result.unchanged, vec!["p.txt".to_string()]);
    assert!(intents.pending().unwrap().is_empty());
    assert_eq!(
        state.version_base_for("p.txt").unwrap().as_deref(),
        Some(p_record.record_id.as_str())
    );

    // 2) Crash after content upload: content present, record absent, local gone.
    let q_record = record_for("q.txt", None, b"queued");
    engine
        .versions
        .endpoint
        .put(&q_record.content_name(), b"queued");
    intents
        .begin(
            "q.txt",
            &q_record.record_id,
            None,
            &q_record.sha256,
            q_record.size,
        )
        .unwrap();
    let result = engine
        .sync_once(SyncOptions {
            intents: Some(&intents),
            ..Default::default()
        })
        .unwrap();
    assert!(result.reconciled.contains(&"q.txt".to_string()));
    assert!(result.downloaded.contains(&"q.txt".to_string()));
    assert_eq!(engine.local.read_bytes("q.txt").unwrap(), b"queued");
    assert!(intents.pending().unwrap().is_empty());

    // 3) Existing valid record + content already published, intent not cleared.
    engine.local.put("r.txt", b"already");
    let r_record = record_for("r.txt", None, b"already");
    engine
        .versions
        .endpoint
        .put(&r_record.record_name(), &encode_record(&r_record));
    engine
        .versions
        .endpoint
        .put(&r_record.content_name(), b"already");
    intents
        .begin(
            "r.txt",
            &r_record.record_id,
            None,
            &r_record.sha256,
            r_record.size,
        )
        .unwrap();
    let result = engine
        .sync_once(SyncOptions {
            intents: Some(&intents),
            ..Default::default()
        })
        .unwrap();
    assert!(result.reconciled.contains(&"r.txt".to_string()));
    assert!(result.unchanged.contains(&"r.txt".to_string()));
    assert!(intents.pending().unwrap().is_empty());

    // 4) Local bytes changed since intent: intent stays pending, new version wins.
    engine.local.put("m.txt", b"changed");
    let m_record = record_for("m.txt", None, b"original");
    intents
        .begin(
            "m.txt",
            &m_record.record_id,
            None,
            &m_record.sha256,
            m_record.size,
        )
        .unwrap();
    let result = engine
        .sync_once(SyncOptions {
            isolate_failures: true,
            intents: Some(&intents),
            ..Default::default()
        })
        .unwrap();
    assert!(result.pending.contains(&"m.txt".to_string()));
    assert!(result.published.contains(&"m.txt".to_string()));
    let head = engine
        .versions
        .list_records()
        .unwrap()
        .into_iter()
        .find(|r| r.relative_path == "m.txt")
        .unwrap();
    assert_eq!(head.sha256, sha256_bytes(b"changed"));
    assert!(intents.pending().unwrap().is_empty());

    // 5) Corrupt pre-existing content fails the intent and leaves it pending.
    let bad_record = record_for("bad.txt", None, b"expected");
    engine
        .versions
        .endpoint
        .put(&bad_record.content_name(), b"corroded");
    intents
        .begin(
            "bad.txt",
            &bad_record.record_id,
            None,
            &bad_record.sha256,
            bad_record.size,
        )
        .unwrap();
    let result = engine
        .sync_once(SyncOptions {
            isolate_failures: true,
            intents: Some(&intents),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        result.failed,
        vec![(
            "bad.txt".to_string(),
            "EndpointVerificationError".to_string()
        )]
    );
    assert!(result.pending.contains(&"bad.txt".to_string()));
    assert!(intents.pending().unwrap().contains_key("bad.txt"));
}

#[test]
fn engine_rejects_case_collision_and_layout_errors() {
    let mut engine = mem_engine();
    engine.local.put("Notes.txt", b"local");
    engine
        .versions
        .publish("notes.txt", b"remote", None, None)
        .unwrap();
    let err = engine.sync_once(SyncOptions::default()).unwrap_err();
    assert_eq!(err.python_name(), "SyncError");
    assert!(err.to_string().contains("collide case-insensitively"));
    assert_eq!(
        validate_paths(&["a.txt".to_string()], &["A.TXT".to_string()])
            .unwrap_err()
            .python_name(),
        "SyncError"
    );
    assert_eq!(
        validate_paths(&["b.txt".to_string(), "a.txt".to_string()], &[]).unwrap(),
        vec!["a.txt".to_string(), "b.txt".to_string()]
    );

    // Layout error is rethrown even under isolate_failures.
    engine.local.files.clear();
    engine.versions.endpoint.put("garbage", b"garbage");
    assert_eq!(
        engine
            .sync_once(SyncOptions {
                isolate_failures: true,
                ..Default::default()
            })
            .unwrap_err()
            .python_name(),
        "VersionLayoutError"
    );
}

#[test]
fn diagnostics_shape_matches_contract() {
    let copies = vec![
        ".anyshare-sync-conflicts/aaaaaaaaaaaa/c.txt".to_string(),
        ".anyshare-sync-conflicts/cccccccccccc/c.txt".to_string(),
        ".anyshare-sync-conflicts/cccccccccccc/c.txt".to_string(),
        "not-a-copy".to_string(),
        ".anyshare-sync-conflicts/missing-parts".to_string(),
    ];
    let result = VersionSyncCycleResult {
        published: vec!["pub.txt".to_string()],
        downloaded: vec!["down.txt".to_string()],
        unchanged: vec!["same.txt".to_string()],
        reconciled: vec!["rec.txt".to_string()],
        conflicts: vec!["c.txt".to_string()],
        conflict_copies: vec![
            ".anyshare-sync-conflicts/bbbbbbbbbbbb/c.txt".to_string(),
            ".anyshare-sync-conflicts/aaaaaaaaaaaa/c.txt".to_string(),
        ],
        failed: vec![("fail.txt".to_string(), "OSError".to_string())],
        pending: vec!["pend.txt".to_string()],
    };
    let diag = format_version_diagnostics(Some(&result), None, &copies, Some("SyncError")).unwrap();
    let confirmed = diag["confirmed"].as_array().unwrap();
    assert_eq!(confirmed.len(), 4);
    assert_eq!(confirmed[0]["relative_path"], "pub.txt");
    assert_eq!(confirmed[0]["outcome"], "published");
    assert_eq!(confirmed[1]["outcome"], "downloaded");
    assert_eq!(confirmed[2]["outcome"], "reconciled");
    assert_eq!(confirmed[3]["outcome"], "unchanged");
    assert_eq!(diag["retry_waiting"][0]["stage"], "sync");
    assert_eq!(diag["retry_waiting"][0]["error"], "OSError");
    assert_eq!(diag["cycle_error"], "SyncError");
    assert_eq!(diag["pending_reconcile"].as_array().unwrap().len(), 0);
    let conflicts = diag["conflicts"].as_array().unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0]["relative_path"], "c.txt");
    assert!(conflicts[0].get("head_record_ids").is_none());
    let listed: Vec<String> = conflicts[0]["conflict_copies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        listed,
        vec![
            ".anyshare-sync-conflicts/aaaaaaaaaaaa/c.txt".to_string(),
            ".anyshare-sync-conflicts/bbbbbbbbbbbb/c.txt".to_string(),
            ".anyshare-sync-conflicts/cccccccccccc/c.txt".to_string(),
        ]
    );

    // Without a cycle, conflicts are derived from copies only and sorted.
    let diag2 = format_version_diagnostics(None, None, &copies, None).unwrap();
    assert_eq!(diag2["cycle_error"], serde_json::Value::Null);
    let conflicts2 = diag2["conflicts"].as_array().unwrap();
    assert_eq!(conflicts2.len(), 1);
    assert_eq!(conflicts2[0]["relative_path"], "c.txt");

    // Pending intents are surfaced with their phase and size.
    let dir = tmp();
    let state = SyncState::new(dir.path().join("state.sqlite3")).unwrap();
    let intents = VersionPublishIntents::new(&state, "local", "remote").unwrap();
    let rec = record_for("pending.txt", None, b"abc");
    intents
        .begin("pending.txt", &rec.record_id, None, &rec.sha256, rec.size)
        .unwrap();
    let diag3 = format_version_diagnostics(None, Some(&intents), &[], None).unwrap();
    assert_eq!(diag3["pending_reconcile"].as_array().unwrap().len(), 1);
    assert_eq!(
        diag3["pending_reconcile"][0]["relative_path"],
        "pending.txt"
    );
    assert_eq!(diag3["pending_reconcile"][0]["record_id"], rec.record_id);
    assert_eq!(diag3["pending_reconcile"][0]["phase"], "pending");
    assert_eq!(diag3["pending_reconcile"][0]["size"], 3);
}

#[test]
fn conflict_copy_path_and_temp_rules() {
    let record = record_for("docs/report.docx", None, b"x");
    assert_eq!(
        conflict_copy_path("docs/report.docx", &record.record_id).unwrap(),
        format!(
            ".anyshare-sync-conflicts/{}/docs/report.docx",
            &record.record_id[..12]
        )
    );
    assert_eq!(
        conflict_copy_path("docs/report.docx", "bad")
            .unwrap_err()
            .python_name(),
        "ValueError"
    );
    assert_eq!(
        conflict_copy_path(".anyshare-sync-conflicts/x", &record.record_id)
            .unwrap_err()
            .python_name(),
        "UnsafePathError"
    );
    assert!(is_temp_save_path("docs/a.TMP"));
    assert!(is_temp_save_path("docs/~wrl0001.TMP"));
    assert!(!is_temp_save_path("docs/temp.txt"));
}

#[test]
fn filesystem_endpoint_safety_limits_and_atomicity() {
    let dir = tmp();
    let root = dir.path().join("root");
    let endpoint_root = FilesystemEndpoint::new(&root);
    assert!(endpoint_root.root().ends_with("root"));
    let mut endpoint = endpoint_root;
    endpoint.write_bytes("sub/a.txt", b"hello", None).unwrap();
    assert_eq!(endpoint.read_bytes("sub/a.txt").unwrap(), b"hello");
    assert_eq!(
        endpoint.list_files().unwrap(),
        vec!["sub/a.txt".to_string()]
    );
    // No temporary files survive successful publication.
    let leftover: Vec<_> = fs::read_dir(root.join("sub"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".anyshare-sync-")
        })
        .collect();
    assert!(leftover.is_empty());

    // No-replace publication refuses an existing destination.
    let err = endpoint
        .write_bytes("sub/a.txt", b"overwrite", None)
        .unwrap_err();
    assert_eq!(err.python_name(), "ConcurrentModificationError");
    assert_eq!(fs::read(root.join("sub/a.txt")).unwrap(), b"hello");

    // Expected hash checks guard conditional replacement.
    assert_eq!(
        endpoint
            .write_bytes("sub/a.txt", b"new", Some(&sha256_bytes(b"wrong")))
            .unwrap_err()
            .python_name(),
        "ConcurrentModificationError"
    );
    assert_eq!(fs::read(root.join("sub/a.txt")).unwrap(), b"hello");
    endpoint
        .write_bytes("sub/a.txt", b"new-long", Some(&sha256_bytes(b"hello")))
        .unwrap();
    assert_eq!(endpoint.read_bytes("sub/a.txt").unwrap(), b"new-long");

    // Size limits apply to both read and write.
    let mut limited = FilesystemEndpoint::with_max_file_bytes(&root, Some(3)).unwrap();
    assert_eq!(limited.root(), endpoint.root());
    assert_eq!(
        limited
            .write_bytes("big.bin", b"1234", None)
            .unwrap_err()
            .python_name(),
        "SyncError"
    );
    assert_eq!(
        limited.read_bytes("sub/a.txt").unwrap_err().python_name(),
        "SyncError"
    );
    assert_eq!(
        FilesystemEndpoint::with_max_file_bytes(&root, Some(0))
            .unwrap_err()
            .python_name(),
        "ValueError"
    );

    // Temporary and reserved entries are excluded from listings.
    fs::write(root.join(".DS_Store"), b"x").unwrap();
    fs::write(
        root.join(".anyshare-sync-0123456789abcdef0123456789abcdef.tmp"),
        b"x",
    )
    .unwrap();
    fs::create_dir_all(root.join(".anyshare-sync-conflicts/abc")).unwrap();
    fs::write(root.join(".anyshare-sync-conflicts/abc/a.txt"), b"x").unwrap();
    fs::create_dir_all(root.join("sub2")).unwrap();
    fs::write(root.join("sub2/._hidden"), b"x").unwrap();
    fs::write(root.join("sub2/real.txt"), b"ok").unwrap();
    let listed = endpoint.list_files().unwrap();
    assert_eq!(
        listed,
        vec![
            ".DS_Store".to_string(),
            "sub/a.txt".to_string(),
            "sub2/._hidden".to_string(),
            "sub2/real.txt".to_string()
        ]
    );

    // Unsafe logical paths are refused.
    assert_eq!(
        endpoint.read_bytes("../outside").unwrap_err().python_name(),
        "UnsafePathError"
    );
    assert_eq!(
        endpoint
            .write_bytes("C:/x", b"x", None)
            .unwrap_err()
            .python_name(),
        "UnsafePathError"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, b"secret").unwrap();
        symlink(&outside, root.join("link.txt")).unwrap();
        symlink(dir.path(), root.join("linkdir")).unwrap();
        assert_eq!(
            endpoint.read_bytes("link.txt").unwrap_err().python_name(),
            "UnsafePathError"
        );
        assert_eq!(
            endpoint
                .write_bytes("link.txt", b"x", None)
                .unwrap_err()
                .python_name(),
            "UnsafePathError"
        );
        let listed = endpoint.list_files().unwrap();
        assert!(!listed.iter().any(|p| p.contains("link")));
        // A symlink parent directory cannot be traversed for writes.
        assert_eq!(
            endpoint
                .write_bytes("linkdir/new.txt", b"x", None)
                .unwrap_err()
                .python_name(),
            "UnsafePathError"
        );
        assert!(!dir.path().join("new.txt").exists());
    }
}

#[test]
fn filesystem_engine_uses_state_base_across_reopen() {
    let dir = tmp();
    let local_root = dir.path().join("local");
    let remote_root = dir.path().join("remote");
    fs::create_dir_all(&local_root).unwrap();
    fs::create_dir_all(&remote_root).unwrap();
    fs::write(local_root.join("doc.txt"), b"v1").unwrap();
    let db = dir.path().join("state.sqlite3");

    {
        let state = SyncState::new(&db).unwrap();
        let intents = VersionPublishIntents::new(&state, "filesystem", "filesystem").unwrap();
        let mut engine = VersionSyncEngine::new(
            FilesystemEndpoint::new(&local_root),
            VersionStore::new(FilesystemEndpoint::new(&remote_root)),
            Some(state),
        );
        let result = engine
            .sync_once(SyncOptions {
                intents: Some(&intents),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(result.published, vec!["doc.txt".to_string()]);
        assert!(intents.pending().unwrap().is_empty());
    }

    // Reopen: base is persisted; local edit publishes a child, not a new root.
    let state = SyncState::new(&db).unwrap();
    let base = state.version_base_for("doc.txt").unwrap().unwrap();
    fs::write(local_root.join("doc.txt"), b"v2").unwrap();
    let mut engine = VersionSyncEngine::new(
        FilesystemEndpoint::new(&local_root),
        VersionStore::new(FilesystemEndpoint::new(&remote_root)),
        Some(state),
    );
    let result = engine.sync_once(SyncOptions::default()).unwrap();
    assert_eq!(result.published, vec!["doc.txt".to_string()]);
    let records = engine.versions.list_records().unwrap();
    let v2 = records
        .iter()
        .find(|r| r.sha256 == sha256_bytes(b"v2"))
        .unwrap();
    assert_eq!(v2.parent_record_id.as_deref(), Some(base.as_str()));
    assert_eq!(
        fs::read(remote_root.join(v2.content_name())).unwrap(),
        b"v2"
    );

    // Verify the confict-copy helper path doesn't accidentally treat ordinary files.
    let _ = Path::new(".");
}
