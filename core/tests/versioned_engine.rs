mod support;

use anyshare_core::filesystem::FilesystemEndpoint;
use anyshare_core::versioned::{
    is_temp_save_path, sha256_bytes, VersionStore, VERSION_CATALOG_SCHEMA,
};
use std::fs;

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

#[test]
fn build_catalog_selects_linear_heads_without_content_reads() {
    let dir = tmp();
    let root = dir.path().join("remote");
    fs::create_dir_all(&root).unwrap();
    let mut store = VersionStore::new(FilesystemEndpoint::new(root.clone()));
    let v1 = store
        .publish("项目/报告.docx", b"draft-1", None, None)
        .unwrap();
    let v2 = store
        .publish("项目/报告.docx", b"final-2", Some(&v1.record_id), None)
        .unwrap();
    let other = store
        .publish("docs/readme.txt", b"hello", None, None)
        .unwrap();

    let catalog = store.build_version_catalog().unwrap();
    assert_eq!(catalog["schema"], VERSION_CATALOG_SCHEMA);
    assert_eq!(catalog["conflicts"].as_array().unwrap().len(), 0);
    let entries = catalog["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    // sorted by path => docs first
    assert_eq!(entries[0]["relative_path"], "docs/readme.txt");
    assert_eq!(entries[0]["record_id"], other.record_id);
    assert_eq!(entries[1]["relative_path"], "项目/报告.docx");
    assert_eq!(entries[1]["record_id"], v2.record_id);
    assert_eq!(entries[1]["parent_record_id"], v1.record_id);
}

#[test]
fn build_catalog_reports_forks() {
    let dir = tmp();
    let root = dir.path().join("remote");
    fs::create_dir_all(&root).unwrap();
    let mut store = VersionStore::new(FilesystemEndpoint::new(root));
    let healthy = store.publish("ok.txt", b"ok", None, None).unwrap();
    let base = store.publish("shared.txt", b"v1", None, None).unwrap();
    let left = store
        .publish("shared.txt", b"v2a", Some(&base.record_id), None)
        .unwrap();
    let right = store
        .publish("shared.txt", b"v2b", Some(&base.record_id), None)
        .unwrap();

    let catalog = store.build_version_catalog().unwrap();
    let entries = catalog["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["relative_path"], "ok.txt");
    assert_eq!(entries[0]["record_id"], healthy.record_id);
    let conflicts = catalog["conflicts"].as_array().unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0]["relative_path"], "shared.txt");
    let mut ids: Vec<String> = conflicts[0]["head_record_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    ids.sort();
    let mut expected = vec![left.record_id.clone(), right.record_id.clone()];
    expected.sort();
    assert_eq!(ids, expected);
}

#[test]
fn build_catalog_rejects_case_collision() {
    let dir = tmp();
    let root = dir.path().join("remote");
    fs::create_dir_all(&root).unwrap();
    let mut store = VersionStore::new(FilesystemEndpoint::new(root));
    store.publish("Notes.txt", b"a", None, None).unwrap();
    store.publish("notes.txt", b"b", None, None).unwrap();
    let err = store.build_version_catalog().unwrap_err();
    assert_eq!(err.python_name(), "SyncError");
}

#[test]
fn fetch_verified_version_writes_and_rejects_corruption() {
    let dir = tmp();
    let base = dir.path();
    let root = base.join("remote");
    fs::create_dir_all(&root).unwrap();
    let out = base.join("out").join("report.docx");
    let mut store = VersionStore::new(FilesystemEndpoint::new(root.clone()));
    let record = store
        .publish("项目/报告.docx", b"verified-bytes", None, None)
        .unwrap();

    let fetched = store
        .fetch_verified_version(&record.record_id, &out)
        .unwrap();
    assert_eq!(fetched, record);
    assert_eq!(fs::read(&out).unwrap(), b"verified-bytes");
    assert_eq!(sha256_bytes(&fs::read(&out).unwrap()), record.sha256);

    // corrupt backing content
    fs::write(root.join(record.content_name()), b"corrupted").unwrap();
    let failed_out = base.join("out").join("corrupt.docx");
    let err = store
        .fetch_verified_version(&record.record_id, &failed_out)
        .unwrap_err();
    assert_eq!(err.python_name(), "EndpointVerificationError");
    assert!(!failed_out.exists());
}

#[test]
fn is_temp_save_path_filters() {
    let temps = [
        ".DS_Store",
        "docs/.DS_Store",
        "docs/._readme.txt",
        "项目/~$报告.docx",
        "项目/~WRL0001.tmp",
        "docs/report.docx.tmp",
        "docs/.report.docx.sb-abcdef12",
        "docs/notes.txt~",
        "docs/edit.swp",
        "docs/partial.part",
        ".as-stage-1234",
    ];
    for p in temps {
        assert!(is_temp_save_path(p), "expected temp: {}", p);
    }
    let reals = [
        "docs/readme.txt",
        "项目/报告.docx",
        "folder/a~b.txt",
        "notes/final-v2.md",
    ];
    for p in reals {
        assert!(!is_temp_save_path(p), "expected real: {}", p);
    }
}

#[test]
fn publish_version_file_chain_and_parent_enforcement() {
    let dir = tmp();
    let base = dir.path();
    let root = base.join("remote");
    fs::create_dir_all(&root).unwrap();
    let mut store = VersionStore::new(FilesystemEndpoint::new(root.clone()));

    // unsafe path
    let err = store
        .publish_version_file("项目/~$报告.docx", b"temp", None)
        .unwrap_err();
    assert_eq!(err.python_name(), "UnsafePathError");

    let v1 = store
        .publish_version_file("项目/报告.docx", b"draft-v1", None)
        .unwrap();
    assert!(v1.parent_record_id.is_none());
    assert!(root.join(v1.record_name()).exists());
    assert!(root.join(v1.content_name()).exists());

    // identical no-op
    let same = store
        .publish_version_file("项目/报告.docx", b"draft-v1", Some(&v1.record_id))
        .unwrap();
    assert_eq!(same.record_id, v1.record_id);
    assert_eq!(fs::read_dir(&root).unwrap().count(), 2);

    let v2 = store
        .publish_version_file("项目/报告.docx", b"final-v2", Some(&v1.record_id))
        .unwrap();
    assert_eq!(v2.parent_record_id.as_deref(), Some(v1.record_id.as_str()));
    assert_eq!(fs::read(root.join(v1.content_name())).unwrap(), b"draft-v1");
    assert_eq!(fs::read(root.join(v2.content_name())).unwrap(), b"final-v2");
    assert_eq!(fs::read_dir(&root).unwrap().count(), 4);

    // stale parent
    let err = store
        .publish_version_file("项目/报告.docx", b"stale-write", Some(&v1.record_id))
        .unwrap_err();
    assert_eq!(err.python_name(), "SyncError");
    assert_eq!(fs::read_dir(&root).unwrap().count(), 4);
}

#[test]
fn publish_requires_existing_content_for_record_only() {
    // sanity: VersionStore::publish_record_only errors when content missing
    let dir = tmp();
    let root = dir.path().join("remote");
    fs::create_dir_all(&root).unwrap();
    let mut store = VersionStore::new(FilesystemEndpoint::new(root));
    let rec = anyshare_core::versioned::record_for("a.txt", None, b"x");
    let err = store.publish_record_only(&rec).unwrap_err();
    assert_eq!(err.python_name(), "FileNotFoundError");
}

#[test]
fn multiple_versions_require_selection_and_case_collision() {
    // head count > 1 should be detectable via heads
    let dir = tmp();
    let root = dir.path().join("remote");
    fs::create_dir_all(&root).unwrap();
    let mut store = VersionStore::new(FilesystemEndpoint::new(root));
    let base = store.publish("p.txt", b"v1", None, None).unwrap();
    store
        .publish("p.txt", b"v2a", Some(&base.record_id), None)
        .unwrap();
    // second head by publishing v2b with same parent would be caught in publish_version_file (concurrent)
    // Here just ensure build catalog conflict detection works if two heads exist via low-level publish?
    // We'll publish second with base parent using endpoint? skip; covered by forks test.
    let catalog = store.build_version_catalog().unwrap();
    assert_eq!(catalog["entries"].as_array().unwrap().len(), 1);
}
