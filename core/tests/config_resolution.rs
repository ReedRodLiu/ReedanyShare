mod support;

use anyshare_core::config::load_config;
use support::*;

fn base(local_root: &str) -> serde_json::Value {
    serde_json::json!({
        "server_url": "https://sync.example.invalid",
        "username": "synthetic-user",
        "local_root": local_root,
    })
}

#[cfg(unix)]
#[test]
fn local_root_resolves_symlinks_like_python_path_resolve() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    let sub = real.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    // symlink component followed by ../sub/../ missing tail
    let configured = link.join("sub").join("..").join("sync-root");
    let value = base(&configured.display().to_string());
    let cfg_path = write_config(dir.path(), &value);
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let expected = std::fs::canonicalize(&real).unwrap().join("sync-root");
    assert_eq!(cfg.local_root, expected.display().to_string());

    // A trailing nonexistent directory below a symlink is still resolved.
    let configured = link.join("nested").join("leaf");
    let value = base(&configured.display().to_string());
    let cfg_path = write_config(dir.path(), &value);
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let expected = std::fs::canonicalize(&real)
        .unwrap()
        .join("nested")
        .join("leaf");
    assert_eq!(cfg.local_root, expected.display().to_string());
}

#[cfg(unix)]
#[test]
fn pinned_certificate_path_resolves_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let real_cert = dir.path().join("real-cert.pem");
    write_file(&real_cert, "dummy");
    let link = dir.path().join("link-cert.pem");
    std::os::unix::fs::symlink(&real_cert, &link).unwrap();
    let value = serde_json::json!({
        "server_url": "https://sync.example.invalid",
        "username": "synthetic-user",
        "local_root": dir.path().join("root").display().to_string(),
        "tls_pinned_leaf_certificate": link.display().to_string(),
        "tls_pinned_leaf_sha256": "a".repeat(64),
        "connect_to_host": "127.0.0.1",
    });
    let cfg_path = write_config(dir.path(), &value);
    let cfg = load_config(Some(&cfg_path)).unwrap();
    assert_eq!(
        cfg.tls_pinned_leaf_certificate.as_deref(),
        Some(
            std::fs::canonicalize(&real_cert)
                .unwrap()
                .display()
                .to_string()
                .as_str()
        )
    );
}

#[test]
fn unsupported_version_values_are_rejected() {
    for bad in [
        serde_json::json!(2),
        serde_json::json!("1"),
        serde_json::json!(null),
        serde_json::json!(false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut value = base(&dir.path().join("root").display().to_string());
        value["version"] = bad.clone();
        let cfg_path = write_config(dir.path(), &value);
        let error = load_config(Some(&cfg_path)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unsupported configuration version"),
            "version {bad} gave {error}"
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let mut value = base(&dir.path().join("root").display().to_string());
    value["version"] = serde_json::json!(1);
    let cfg_path = write_config(dir.path(), &value);
    load_config(Some(&cfg_path)).unwrap();
}
