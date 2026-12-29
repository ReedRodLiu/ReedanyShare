mod support;

use anyshare_core::state::{RemoteWriteIntents, SyncState, VersionPublishIntents};
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn temp_testdir() -> tempfile::TempDir {
    #[cfg(windows)]
    {
        tempfile::tempdir().unwrap()
    }
    #[cfg(not(windows))]
    {
        tempfile::tempdir_in("/private/tmp").unwrap()
    }
}

fn python_venv_path(root: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let standard = root.join(".venv/Scripts/python.exe");
        if standard.exists() {
            standard
        } else {
            root.join(".venv-win-external-py312/Scripts/python.exe")
        }
    }
    #[cfg(not(windows))]
    {
        root.join(".venv/bin/python")
    }
}

fn python_exe() -> String {
    if let Ok(v) = std::env::var("PYTHON") {
        if !v.is_empty() {
            return v;
        }
    }
    let root = repo_root();
    let direct = python_venv_path(&root);
    if direct.exists() {
        return direct.to_string_lossy().to_string();
    }
    if let Ok(out) = Command::new("git")
        .args([
            "-C",
            &root.to_string_lossy(),
            "rev-parse",
            "--path-format=absolute",
            "--git-common-dir",
        ])
        .output()
    {
        if out.status.success() {
            let common = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
            if let Some(main_root) = common.parent() {
                let candidate = python_venv_path(main_root);
                if candidate.exists() {
                    return candidate.to_string_lossy().to_string();
                }
            }
        }
    }
    "python3".to_string()
}

fn python_tmpdir() -> String {
    #[cfg(windows)]
    {
        std::env::temp_dir().to_string_lossy().into_owned()
    }
    #[cfg(not(windows))]
    {
        "/private/tmp".to_string()
    }
}

fn run_python(code: &str, args: &[&str]) -> String {
    let root = repo_root();
    let out = Command::new(python_exe())
        .arg("-c")
        .arg(code)
        .args(args)
        .env("PYTHONPATH", &root)
        .env("TMPDIR", python_tmpdir())
        .output()
        .expect("run python");
    if !out.status.success() {
        panic!(
            "python failed: {}\nstderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn state_db_path(dir: &Path) -> PathBuf {
    dir.join("state.sqlite3")
}

#[test]
fn python_state_db_opens_in_rust() {
    let dir = temp_testdir();
    let db = state_db_path(dir.path());
    let code = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState
db = Path(sys.argv[1])
SyncState(db)
print("ok")
"#;
    run_python(code, &[db.to_str().unwrap()]);
    let state = SyncState::new(&db).unwrap();
    // integrity check via reading (SyncState::new already did)
    assert!(state.database_path().exists());
    // baseline round trip default None
    assert_eq!(state.baseline_for("a.txt").unwrap(), None);
}

#[test]
fn rust_state_db_opens_in_python() {
    let dir = temp_testdir();
    let db = state_db_path(dir.path());
    let state = SyncState::new(&db).unwrap();
    state.set_version_base("a.txt", &"a".repeat(64)).unwrap();
    // verify python can open
    let code = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState
db = Path(sys.argv[1])
s = SyncState(db)
print(s.version_base_for("a.txt"))
"#;
    let out = run_python(code, &[db.to_str().unwrap()]);
    assert!(out.trim().contains(&"a".repeat(64)));
}

#[test]
fn baseline_round_trip_python_to_rust() {
    let dir = temp_testdir();
    let db = state_db_path(dir.path());
    let code = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState
db = Path(sys.argv[1])
s = SyncState(db)
with s.cycle("local", "remote") as cycle:
    cycle.set_baseline("b.txt", "b"*64)
print("done")
"#;
    run_python(code, &[db.to_str().unwrap()]);
    let state = SyncState::new(&db).unwrap();
    assert_eq!(state.baseline_for("b.txt").unwrap(), Some("b".repeat(64)));
    // rust writes
    state.set_version_base("c.txt", &"c".repeat(64)).unwrap();
    // python reads
    let code2 = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState
db = Path(sys.argv[1])
s = SyncState(db)
print(s.version_base_for("c.txt"))
"#;
    let out = run_python(code2, &[db.to_str().unwrap()]);
    assert!(out.trim().contains(&"c".repeat(64)));
}

#[test]
fn remote_write_intents_interop() {
    let dir = temp_testdir();
    let db = state_db_path(dir.path());
    // python creates state + intent
    let code = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState, RemoteWriteIntents
db = Path(sys.argv[1])
state = SyncState(db)
intents = RemoteWriteIntents(state, "local", "remote")
intents.begin("r.txt", "d"*64, None)
print("done")
"#;
    run_python(code, &[db.to_str().unwrap()]);
    let state = SyncState::new(&db).unwrap();
    let intents = RemoteWriteIntents::new(&state, "local", "remote").unwrap();
    let pending = intents.pending().unwrap();
    assert!(pending.contains_key("r.txt"));
    // rust clear confirmed? use begin+... just check pending count
    assert_eq!(pending.len(), 1);
}

#[test]
fn version_publish_intents_interop() {
    let dir = temp_testdir();
    let db = state_db_path(dir.path());
    let code = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState, VersionPublishIntents
db = Path(sys.argv[1])
state = SyncState(db)
intents = VersionPublishIntents(state, "local", "remote")
intents.begin(relative_path="v.txt", record_id="1"*64, parent_record_id=None, sha256="e"*64, size=5)
print("done")
"#;
    run_python(code, &[db.to_str().unwrap()]);
    let state = SyncState::new(&db).unwrap();
    let intents = VersionPublishIntents::new(&state, "local", "remote").unwrap();
    let pending = intents.pending().unwrap();
    assert!(pending.contains_key("v.txt"));
}

#[test]
fn migration_empty_db_initialized() {
    let dir = temp_testdir();
    let db = state_db_path(dir.path());
    // create empty sqlite db with user_version 0
    let code = r#"
import sys, sqlite3
from pathlib import Path
db = Path(sys.argv[1])
con = sqlite3.connect(db)
con.execute("PRAGMA user_version = 0")
con.commit()
con.close()
print("done")
"#;
    run_python(code, &[db.to_str().unwrap()]);
    // rust should initialize schema
    let state = SyncState::new(&db).unwrap();
    assert!(state.baseline_for("x.txt").unwrap().is_none());
    // python opens
    let code2 = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState
db = Path(sys.argv[1])
SyncState(db)
print("ok")
"#;
    run_python(code2, &[db.to_str().unwrap()]);
}

#[test]
fn integrity_check_ok_on_python_db() {
    let dir = temp_testdir();
    let db = state_db_path(dir.path());
    let code = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState
db = Path(sys.argv[1])
SyncState(db)
print("done")
"#;
    run_python(code, &[db.to_str().unwrap()]);
    let state = SyncState::new(&db).unwrap();
    // force integrity check by connecting
    let _ = state.connect().unwrap();
}

#[test]
fn python_conflicts_and_baselines_round_trip_through_rust() {
    let dir = temp_testdir();
    let db = state_db_path(dir.path());
    let code = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState
db = Path(sys.argv[1])
s = SyncState(db)
with s.cycle("local", "remote") as cycle:
    cycle.set_baseline("a.txt", "1" * 64)
    cycle.record_conflict(
        "b.txt",
        baseline_sha256=None,
        local_sha256="2" * 64,
        remote_sha256="3" * 64,
        conflict_copy_path=".anyshare-sync-conflicts/b.txt/copy",
    )
s.set_version_base("c.txt", "4" * 64)
print("ok")
"#;
    run_python(code, &[db.to_str().unwrap()]);

    let state = SyncState::new(&db).unwrap();
    assert_eq!(state.baseline_for("a.txt").unwrap(), Some("1".repeat(64)));
    assert_eq!(
        state.version_base_for("c.txt").unwrap(),
        Some("4".repeat(64))
    );
    let conflicts = state.conflicts(None).unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].relative_path, "b.txt");
    assert_eq!(conflicts[0].status, "frozen");
    assert!(state.conflicts(Some("resolved")).unwrap().is_empty());
    assert_eq!(
        state.conflicts(Some("bogus")).unwrap_err().python_name(),
        "ValueError"
    );

    state
        .cycle("local", "remote", |cycle| {
            assert!(cycle.resolve_conflict("b.txt", &"5".repeat(64))?);
            assert!(cycle.record_conflict(
                "d.txt",
                Some(&"6".repeat(64)),
                &"7".repeat(64),
                &"8".repeat(64),
                ".anyshare-sync-conflicts/d.txt/copy",
            )?);
            Ok(())
        })
        .unwrap();

    let check = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState
s = SyncState(Path(sys.argv[1]))
assert s.baseline_for("a.txt") == "1" * 64
assert s.baseline_for("b.txt") == "5" * 64
assert s.version_base_for("c.txt") == "4" * 64
by_path = {row["relative_path"]: row for row in s.conflicts()}
assert by_path["b.txt"]["status"] == "resolved"
assert by_path["b.txt"]["resolved_sha256"] == "5" * 64
assert by_path["d.txt"]["status"] == "frozen"
assert by_path["d.txt"]["baseline_sha256"] == "6" * 64
print("ok")
"#;
    assert_eq!(run_python(check, &[db.to_str().unwrap()]).trim(), "ok");
}

#[test]
fn endpoint_binding_is_enforced_both_ways() {
    let dir = temp_testdir();
    let db = state_db_path(dir.path());
    let code = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState, RemoteWriteIntents, VersionPublishIntents
db = Path(sys.argv[1])
s = SyncState(db)
with s.cycle("local-a", "remote-a") as cycle:
    cycle.set_baseline("a.txt", "a" * 64)
for cls in (RemoteWriteIntents, VersionPublishIntents):
    obj = cls(s, "local-a", "remote-a")
    obj.pending()
print("ok")
"#;
    run_python(code, &[db.to_str().unwrap()]);

    let state = SyncState::new(&db).unwrap();
    let err = state
        .cycle("local-b", "remote-a", |_cycle| Ok(()))
        .unwrap_err();
    assert_eq!(err.python_name(), "StateError");
    let intents = RemoteWriteIntents::new(&state, "local-b", "remote-a").unwrap();
    assert_eq!(intents.pending().unwrap_err().python_name(), "StateError");
    let version_intents = VersionPublishIntents::new(&state, "local-a", "remote-b").unwrap();
    assert_eq!(
        version_intents.pending().unwrap_err().python_name(),
        "StateError"
    );

    // A failed cycle must roll back the baseline and any newly bound identities.
    let fresh = temp_testdir();
    let fresh_db = state_db_path(fresh.path());
    let fresh_state = SyncState::new(&fresh_db).unwrap();
    let failure = fresh_state.cycle("local-a", "remote-a", |cycle| {
        cycle.set_baseline("x.txt", &"b".repeat(64))?;
        Err::<(), _>(anyshare_core::error::CoreError::value("abort"))
    });
    assert!(failure.is_err());
    assert_eq!(fresh_state.baseline_for("x.txt").unwrap(), None);
    fresh_state
        .cycle("local-b", "remote-b", |cycle| {
            assert_eq!(cycle.baseline_for("x.txt")?, None);
            Ok(())
        })
        .unwrap();
}

#[test]
fn invalid_state_files_are_rejected_like_python() {
    let dir = temp_testdir();
    let root = dir.path();

    let newer = root.join("newer.sqlite3");
    run_python(
        r#"
import sys, sqlite3
con = sqlite3.connect(sys.argv[1])
con.execute("CREATE TABLE t (x)")
con.execute("PRAGMA user_version = 2")
con.commit()
"#,
        &[newer.to_str().unwrap()],
    );
    assert_eq!(
        SyncState::new(&newer).unwrap_err().python_name(),
        "StateError"
    );

    let unversioned = root.join("unversioned.sqlite3");
    run_python(
        r#"
import sys, sqlite3
con = sqlite3.connect(sys.argv[1])
con.execute("CREATE TABLE t (x)")
con.commit()
"#,
        &[unversioned.to_str().unwrap()],
    );
    assert_eq!(
        SyncState::new(&unversioned).unwrap_err().python_name(),
        "StateError"
    );

    let corrupt = root.join("corrupt.sqlite3");
    std::fs::write(&corrupt, b"this is not a sqlite database").unwrap();
    assert_eq!(
        SyncState::new(&corrupt).unwrap_err().python_name(),
        "StateError"
    );

    #[cfg(unix)]
    {
        let target = root.join("target.sqlite3");
        SyncState::new(&target).unwrap();
        let link = root.join("link.sqlite3");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            SyncState::new(&link).unwrap_err().python_name(),
            "StateError"
        );
    }

    let directory = root.join("directory.sqlite3");
    std::fs::create_dir(&directory).unwrap();
    assert_eq!(
        SyncState::new(&directory).unwrap_err().python_name(),
        "StateError"
    );

    // Rust-created databases must also satisfy Python's validation.
    let ok = root.join("rust-ok.sqlite3");
    SyncState::new(&ok).unwrap();
    let code = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState
SyncState(Path(sys.argv[1]))
print("ok")
"#;
    assert_eq!(run_python(code, &[ok.to_str().unwrap()]).trim(), "ok");
}

#[test]
fn remote_write_intents_lifecycle_interop() {
    let dir = temp_testdir();
    let db = state_db_path(dir.path());
    let state = SyncState::new(&db).unwrap();
    let intents = RemoteWriteIntents::new(&state, "local", "remote").unwrap();
    let id = intents
        .begin("dir/one.txt", &"1".repeat(64), Some(&"2".repeat(64)))
        .unwrap();
    assert_eq!(id.len(), 32);
    assert_eq!(
        intents
            .begin("dir/one.txt", &"3".repeat(64), None)
            .unwrap_err()
            .python_name(),
        "StateError"
    );
    assert_eq!(
        intents
            .begin("bad/../path", &"3".repeat(64), None)
            .unwrap_err()
            .python_name(),
        "UnsafePathError"
    );
    let pending = intents.pending().unwrap();
    let entry = pending.get("dir/one.txt").unwrap();
    assert_eq!(entry.intent_id, id);
    assert_eq!(entry.desired_sha256, "1".repeat(64));
    assert_eq!(entry.expected_sha256, Some("2".repeat(64)));

    // Python sees Rust's intent and adds a second one.
    let code = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState, RemoteWriteIntents
s = SyncState(Path(sys.argv[1]))
intents = RemoteWriteIntents(s, "local", "remote")
pending = intents.pending()
assert set(pending) == {"dir/one.txt"}
assert pending["dir/one.txt"].expected_sha256 == "2" * 64
intents.begin("two.txt", "4" * 64, None)
print("ok")
"#;
    assert_eq!(run_python(code, &[db.to_str().unwrap()]).trim(), "ok");
    let pending = intents.pending().unwrap();
    assert_eq!(pending.len(), 2);

    // Clearing with the wrong intent id or digest leaves the intent intact.
    let two = pending.get("two.txt").unwrap().clone();
    let mut wrong = std::collections::BTreeMap::new();
    wrong.insert("two.txt".to_string(), ("0".repeat(32), "4".repeat(64)));
    intents.clear_confirmed(&wrong).unwrap();
    assert_eq!(intents.pending().unwrap().len(), 2);
    let mut right = std::collections::BTreeMap::new();
    right.insert(
        "two.txt".to_string(),
        (two.intent_id.clone(), two.desired_sha256.clone()),
    );
    intents.clear_confirmed(&right).unwrap();
    assert_eq!(intents.pending().unwrap().len(), 1);

    let check = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState, RemoteWriteIntents
s = SyncState(Path(sys.argv[1]))
assert set(RemoteWriteIntents(s, "local", "remote").pending()) == {"dir/one.txt"}
print("ok")
"#;
    assert_eq!(run_python(check, &[db.to_str().unwrap()]).trim(), "ok");
}

#[test]
fn version_publish_intents_lifecycle_interop() {
    let dir = temp_testdir();
    let db = state_db_path(dir.path());
    let state = SyncState::new(&db).unwrap();
    let intents = VersionPublishIntents::new(&state, "local", "remote").unwrap();
    intents
        .begin("docs/a.txt", &"1".repeat(64), None, &"2".repeat(64), 42)
        .unwrap();
    assert_eq!(
        intents
            .begin("docs/a.txt", &"3".repeat(64), None, &"4".repeat(64), -1)
            .unwrap_err()
            .python_name(),
        "ValueError"
    );

    let code = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState, VersionPublishIntents
s = SyncState(Path(sys.argv[1]))
intents = VersionPublishIntents(s, "local", "remote")
pending = intents.pending()
entry = pending["docs/a.txt"]
assert entry.record_id == "1" * 64
assert entry.parent_record_id is None
assert entry.sha256 == "2" * 64
assert entry.size == 42
assert entry.phase == "pending"
intents.mark_phase("docs/a.txt", "1" * 64, "content_uploaded")
print("ok")
"#;
    assert_eq!(run_python(code, &[db.to_str().unwrap()]).trim(), "ok");

    let pending = intents.pending().unwrap();
    assert_eq!(pending["docs/a.txt"].phase, "content_uploaded");
    intents
        .begin(
            "docs/a.txt",
            &"5".repeat(64),
            Some(&"1".repeat(64)),
            &"6".repeat(64),
            7,
        )
        .unwrap();
    let pending = intents.pending().unwrap();
    assert_eq!(pending["docs/a.txt"].record_id, "5".repeat(64));
    assert_eq!(pending["docs/a.txt"].parent_record_id, Some("1".repeat(64)));
    assert_eq!(pending["docs/a.txt"].phase, "pending");
    assert_eq!(
        intents
            .mark_phase("docs/a.txt", &"5".repeat(64), "bogus")
            .unwrap_err()
            .python_name(),
        "ValueError"
    );
    intents
        .mark_phase("docs/a.txt", &"5".repeat(64), "record_published")
        .unwrap();
    assert_eq!(intents.clear("docs/a.txt", &"5".repeat(64)).unwrap(), ());
    assert!(intents.pending().unwrap().is_empty());

    let check = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState, VersionPublishIntents
s = SyncState(Path(sys.argv[1]))
assert VersionPublishIntents(s, "local", "remote").pending() == {}
print("ok")
"#;
    assert_eq!(run_python(check, &[db.to_str().unwrap()]).trim(), "ok");
}

fn run_isolated_command(
    program: &std::ffi::OsStr,
    args: &[&str],
    cwd: &Path,
    env: &[(&str, &str)],
) -> std::process::Output {
    let mut command = Command::new(program);
    command.args(args).current_dir(cwd);
    for (key, value) in env {
        command.env(key, value);
    }
    command.output().expect("run command")
}

#[test]
fn version_status_cli_matches_python_with_populated_state() {
    let dir = temp_testdir();
    let root = dir.path();
    let state_db = root.join("state.versioned.sqlite3");
    let local_root = root.join("local");
    let conflict_dir = local_root.join(".anyshare-sync-conflicts");
    std::fs::create_dir_all(conflict_dir.join("a.txt")).unwrap();
    std::fs::create_dir_all(conflict_dir.join("nested/dir")).unwrap();
    std::fs::write(conflict_dir.join("a.txt/copy-1"), b"one").unwrap();
    std::fs::write(conflict_dir.join("a.txt/copy-2"), b"two").unwrap();
    std::fs::write(conflict_dir.join("nested/dir/copy-3"), b"three").unwrap();
    std::fs::write(conflict_dir.join(".hidden"), b"hidden").unwrap();

    let setup = r#"
import sys
from pathlib import Path
from anyshare_bidir_sync.state import SyncState, VersionPublishIntents
state = SyncState(Path(sys.argv[1]))
intents = VersionPublishIntents(state, "offline-local", "offline-remote")
intents.begin(relative_path="b.txt", record_id="1" * 64, parent_record_id=None, sha256="2" * 64, size=12)
intents.mark_phase("b.txt", "1" * 64, "content_uploaded")
intents.begin(relative_path="c.txt", record_id="3" * 64, parent_record_id="1" * 64, sha256="4" * 64, size=0)
print("ok")
"#;
    run_python(setup, &[state_db.to_str().unwrap()]);

    let home = root.join("home");
    let app_data = root.join("appdata");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&app_data).unwrap();
    let repo_text = repo_root().to_string_lossy().into_owned();
    let tmpdir = python_tmpdir();
    let env = [
        ("HOME", home.to_str().unwrap()),
        ("LOCALAPPDATA", app_data.to_str().unwrap()),
        ("APPDATA", app_data.to_str().unwrap()),
        ("PYTHONPATH", repo_text.as_str()),
        ("TMPDIR", tmpdir.as_str()),
    ];
    let py = python_exe();
    let py_args = [
        "-m",
        "anyshare_bidir_sync",
        "version-status",
        "--state-db",
        state_db.to_str().unwrap(),
        "--local-root",
        local_root.to_str().unwrap(),
        "--local-identity",
        "offline-local",
        "--remote-identity",
        "offline-remote",
    ];
    let core = env!("CARGO_BIN_EXE_anyshare-core");
    let core_args = [
        "version-status",
        "--state-db",
        state_db.to_str().unwrap(),
        "--local-root",
        local_root.to_str().unwrap(),
        "--local-identity",
        "offline-local",
        "--remote-identity",
        "offline-remote",
    ];
    let py_out = run_isolated_command(std::ffi::OsStr::new(&py), &py_args, &repo_root(), &env);
    assert!(
        py_out.status.success(),
        "python failed: {}",
        String::from_utf8_lossy(&py_out.stderr)
    );
    let core_out = run_isolated_command(std::ffi::OsStr::new(core), &core_args, &repo_root(), &env);
    assert!(
        core_out.status.success(),
        "core failed: {}",
        String::from_utf8_lossy(&core_out.stderr)
    );
    let py_json: serde_json::Value = serde_json::from_slice(&py_out.stdout).unwrap();
    let core_json: serde_json::Value = serde_json::from_slice(&core_out.stdout).unwrap();
    assert_eq!(core_json, py_json);
    assert_eq!(py_json["pending_reconcile"].as_array().unwrap().len(), 2);
    assert_eq!(py_json["conflicts"].as_array().unwrap().len(), 3);
    let nested = py_json["conflicts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["relative_path"] == "dir/copy-3")
        .expect("nested conflict copy grouped with split(/, 2)");
    assert_eq!(
        nested["conflict_copies"][0],
        ".anyshare-sync-conflicts/nested/dir/copy-3"
    );

    // Rust takes over the existing Python-created database and adds an intent;
    // the Python CLI must still read the result identically.
    let state = SyncState::new(&state_db).unwrap();
    let intents = VersionPublishIntents::new(&state, "offline-local", "offline-remote").unwrap();
    intents
        .begin("z.txt", &"9".repeat(64), None, &"8".repeat(64), 3)
        .unwrap();
    let py_out = run_isolated_command(std::ffi::OsStr::new(&py), &py_args, &repo_root(), &env);
    assert!(
        py_out.status.success(),
        "python failed: {}",
        String::from_utf8_lossy(&py_out.stderr)
    );
    let core_out = run_isolated_command(std::ffi::OsStr::new(core), &core_args, &repo_root(), &env);
    assert!(
        core_out.status.success(),
        "core failed: {}",
        String::from_utf8_lossy(&core_out.stderr)
    );
    let py_json: serde_json::Value = serde_json::from_slice(&py_out.stdout).unwrap();
    let core_json: serde_json::Value = serde_json::from_slice(&core_out.stdout).unwrap();
    assert_eq!(core_json, py_json);
    assert_eq!(py_json["pending_reconcile"].as_array().unwrap().len(), 3);
}

#[test]
fn pending_writes_cli_matches_python_with_populated_journal() {
    let dir = temp_testdir();
    let root = dir.path();
    let home = root.join("home");
    let app_data = root.join("appdata");
    let local_root = root.join("local");
    for path in [&home, &app_data, &local_root] {
        std::fs::create_dir_all(path).unwrap();
    }
    let config_path = root.join("config.json");
    let repo_text = repo_root().to_string_lossy().into_owned();
    let tmpdir = python_tmpdir();
    let env = [
        ("HOME", home.to_str().unwrap()),
        ("LOCALAPPDATA", app_data.to_str().unwrap()),
        ("APPDATA", app_data.to_str().unwrap()),
        ("PYTHONPATH", repo_text.as_str()),
        ("TMPDIR", tmpdir.as_str()),
    ];
    let setup = r#"
import os, sys
from pathlib import Path
from anyshare_bidir_sync.config import UserConfig, save_config, default_state_path
from anyshare_bidir_sync.filesystem import FilesystemEndpoint
from anyshare_bidir_sync.state import SyncState, RemoteWriteIntents
config_path = Path(sys.argv[1])
local_root = Path(sys.argv[2])
config = UserConfig(
    server_url="https://anyshare.example.invalid",
    username="test-user",
    local_root=str(local_root),
    auth_mode="eac-user",
    sync_mode="versioned",
    remote_root_docid="gns://versioned-root",
    poll_interval_seconds=2,
)
save_config(config, config_path)
local_identity = FilesystemEndpoint(local_root).identity
remote_identity = f"anyshare:{config.server_url}:{config.remote_root_docid}"
state = SyncState(default_state_path("versioned"))
intents = RemoteWriteIntents(state, local_identity, remote_identity)
intents.begin("b.txt", "2" * 64, "1" * 64)
intents.begin("a.txt", "4" * 64, None)
print(local_identity)
"#;
    let setup_out = run_isolated_command(
        std::ffi::OsStr::new(&python_exe()),
        &[
            "-c",
            setup,
            config_path.to_str().unwrap(),
            local_root.to_str().unwrap(),
        ],
        &repo_root(),
        &env,
    );
    assert!(
        setup_out.status.success(),
        "setup failed: {}",
        String::from_utf8_lossy(&setup_out.stderr)
    );
    let local_identity = String::from_utf8_lossy(&setup_out.stdout)
        .trim()
        .to_string();

    // Rust writes into the Python-created state database before both CLIs read it.
    let state_path = app_data.join("AnyShareBidirSync/state.versioned.sqlite3");
    let state = SyncState::new(&state_path).unwrap();
    let intents = RemoteWriteIntents::new(
        &state,
        &local_identity,
        "anyshare:https://anyshare.example.invalid:gns://versioned-root",
    )
    .unwrap();
    intents
        .begin("z.txt", &"9".repeat(64), Some(&"8".repeat(64)))
        .unwrap();

    let py_out = run_isolated_command(
        std::ffi::OsStr::new(&python_exe()),
        &[
            "-m",
            "anyshare_bidir_sync",
            "--config",
            config_path.to_str().unwrap(),
            "pending-writes",
        ],
        &repo_root(),
        &env,
    );
    assert!(
        py_out.status.success(),
        "python failed: {}",
        String::from_utf8_lossy(&py_out.stderr)
    );
    let core = env!("CARGO_BIN_EXE_anyshare-core");
    let core_out = run_isolated_command(
        std::ffi::OsStr::new(core),
        &["pending-writes", "--config", config_path.to_str().unwrap()],
        &repo_root(),
        &env,
    );
    assert!(
        core_out.status.success(),
        "core failed: {}",
        String::from_utf8_lossy(&core_out.stderr)
    );
    let py_json: serde_json::Value = serde_json::from_slice(&py_out.stdout).unwrap();
    let core_json: serde_json::Value = serde_json::from_slice(&core_out.stdout).unwrap();
    assert_eq!(core_json, py_json);
    assert_eq!(py_json["count"], 3);
    assert_eq!(py_json["files"][0]["path"], "a.txt");
    assert_eq!(py_json["files"][1]["path"], "b.txt");
    assert_eq!(py_json["files"][1]["expected_sha256"], "1".repeat(64));
    assert_eq!(py_json["files"][2]["path"], "z.txt");
    assert_eq!(py_json["files"][2]["expected_sha256"], "8".repeat(64));
}
