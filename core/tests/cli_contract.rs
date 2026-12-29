mod support;

use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use support::*;

const BIN: &str = env!("CARGO_BIN_EXE_anyshare-core");

fn run(args: &[&str], envs: &[(&str, &str)], removals: &[&str]) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args);
    cmd.env_remove("ANYSHARE_SIGNIN_PUBLIC_KEY");
    cmd.env_remove("AS_BIDIR_PASSWORD");
    cmd.env_remove("HTTPS_PROXY");
    cmd.env_remove("https_proxy");
    cmd.env_remove("HTTP_PROXY");
    cmd.env_remove("http_proxy");
    cmd.env_remove("ALL_PROXY");
    cmd.env_remove("all_proxy");
    cmd.env("ANYSHARE_CORE_PORT", "0");
    cmd.env("ANYSHARE_CORE_STARTUP_TIMEOUT_MS", "8000");
    // Auto-launched daemons are detached by design; let the short-lived test
    // daemons exit after their final request so test runs leave no orphans.
    cmd.env("ANYSHARE_CORE_DAEMON_IDLE_EXIT_MS", "1200");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    for k in removals {
        cmd.env_remove(k);
    }
    cmd.output().expect("run anyshare-core")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn key_pair(dir: &Path) -> PathBuf {
    let key = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).expect("rsa key");
    let public = RsaPublicKey::from(&key);
    let pem = public.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).unwrap();
    let path = dir.join("signin-public.pem");
    write_file(&path, &pem);
    path
}

fn cli_pinned_config(dir: &Path, origin: &str, cert: &TestCert) -> PathBuf {
    let cert_path = dir.join("leaf.pem");
    write_file(&cert_path, &cert.pem);
    let value = config_json(
        dir,
        origin,
        Some("gns://synthetic-root"),
        pinned_extra(&cert_path, &cert.sha256),
    );
    write_config(dir, &value)
}

#[test]
fn missing_configuration_uses_the_fixed_error_convention() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.json");
    let app = dir.path().join("appdata");
    let output = run(
        &["doctor", "--config", missing.to_str().unwrap()],
        &[("LOCALAPPDATA", app.to_str().unwrap())],
        &[],
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "");
    assert_eq!(
        stderr(&output),
        "Operation failed (FileNotFoundError); error details were omitted to protect credentials.\n"
    );
}

#[test]
fn invalid_configuration_json_uses_the_fixed_error_convention() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    write_file(&path, "not json");
    let output = run(
        &["doctor", "--config", path.to_str().unwrap()],
        &[("LOCALAPPDATA", dir.path().to_str().unwrap())],
        &[],
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output),
        "Operation failed (ValueError); error details were omitted to protect credentials.\n"
    );
}

#[test]
fn credential_source_choices_are_validated_by_the_cli() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    write_file(&path, "{}");
    let output = run(
        &[
            "login",
            "--config",
            path.to_str().unwrap(),
            "--credential-source",
            "bogus",
        ],
        &[],
        &[],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("invalid value 'bogus'"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn doctor_reports_the_safe_configuration_summary() {
    let dir = tempfile::tempdir().unwrap();
    let sync_root = dir.path().join("sync-root");
    std::fs::create_dir_all(&sync_root).unwrap();
    let app = dir.path().join("appdata");
    let value = config_json(
        dir.path(),
        "https://Sync.Example.com:443/",
        Some("gns://synthetic-root"),
        serde_json::json!({}),
    );
    let cfg_path = write_config(dir.path(), &value);
    let output = run(
        &["doctor", "--config", cfg_path.to_str().unwrap()],
        &[("LOCALAPPDATA", app.to_str().unwrap())],
        &[],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let report: Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(report["server_url"], "https://sync.example.com");
    assert_eq!(report["config_path"], cfg_path.display().to_string());
    let expected_root = std::fs::canonicalize(&sync_root)
        .unwrap()
        .display()
        .to_string();
    #[cfg(windows)]
    let expected_root = expected_root
        .strip_prefix(r"\\?\")
        .unwrap_or(&expected_root)
        .to_string();
    assert_eq!(report["local_root"], expected_root);
    assert_eq!(
        report["state_path"],
        app.join("AnyShareBidirSync")
            .join("state.sqlite3")
            .display()
            .to_string()
    );
    assert_eq!(
        report["log_path"],
        app.join("AnyShareBidirSync")
            .join("logs")
            .join("sync.log")
            .display()
            .to_string()
    );
    assert_eq!(report["local_root_exists"], true);
    assert_eq!(report["local_root_is_directory"], true);
    assert_eq!(report["network_checked"], false);
    assert_eq!(report["username_configured"], true);
    assert_eq!(report["tls_verification"], true);
    assert!(!stdout(&output).contains("synthetic-user"));
}

#[test]
fn doctor_rejects_a_state_database_inside_the_local_root() {
    let dir = tempfile::tempdir().unwrap();
    let app = std::fs::canonicalize(dir.path()).unwrap().join("appdata");
    let inside = app.join("AnyShareBidirSync");
    std::fs::create_dir_all(&inside).unwrap();
    let value = serde_json::json!({
        "server_url": "https://sync.example.invalid",
        "username": "synthetic-user",
        "local_root": inside.display().to_string(),
    });
    let cfg_path = write_config(dir.path(), &value);
    let output = run(
        &["doctor", "--config", cfg_path.to_str().unwrap()],
        &[("LOCALAPPDATA", app.to_str().unwrap())],
        &[],
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output),
        "Operation failed (ValueError); error details were omitted to protect credentials.\n"
    );
}

#[test]
fn login_test_runs_a_real_eac_login_and_root_listing() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = key_pair(dir.path());
    let cert = generate_cert("sync-fixture.invalid");
    let server = SequenceServer::start(
        &cert,
        vec![
            HttpResponse::json(
                200,
                &serde_json::json!({"userid": "synthetic-user-id", "tokenid": "cli-token"}),
            ),
            HttpResponse::json(
                200,
                &serde_json::json!({
                    "data": {
                        "dirs": [{"name": "folder", "docid": "gns://folder"}],
                        "files": [
                            {"name": "a.txt", "docid": "gns://a"},
                            {"name": "b.txt", "docid": "gns://b"}
                        ]
                    }
                }),
            ),
        ],
    );
    let origin = server.server.origin("sync-fixture.invalid");
    let cfg_path = cli_pinned_config(dir.path(), &origin, &cert);
    let output = run(
        &[
            "login-test",
            "--config",
            cfg_path.to_str().unwrap(),
            "--credential-source",
            "environment",
            "--password-env",
            "AS_TEST_PW",
        ],
        &[
            ("ANYSHARE_SIGNIN_PUBLIC_KEY", key_path.to_str().unwrap()),
            ("AS_TEST_PW", "synthetic-password"),
            ("LOCALAPPDATA", dir.path().join("appdata").to_str().unwrap()),
        ],
        &[],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let reported: Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(
        reported,
        serde_json::json!({
            "authenticated": true,
            "root_docid": "gns://synthetic-root",
            "folder_count": 1,
            "file_count": 2
        })
    );

    let requests = server.server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].target, "/api/eacp/v1/auth1/getnew");
    assert_eq!(requests[0].json()["account"], "synthetic-user");
    assert_eq!(requests[1].target, "/api/efshttp/v1/dir/list");
    assert_eq!(
        requests[1].header("authorization"),
        Some("Bearer cli-token")
    );
    assert_eq!(
        requests[1].json(),
        serde_json::json!({"docid": "gns://synthetic-root"})
    );
}

#[test]
fn login_command_reports_authenticated() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = key_pair(dir.path());
    let cert = generate_cert("sync-fixture.invalid");
    let server = SequenceServer::start(
        &cert,
        vec![HttpResponse::json(
            200,
            &serde_json::json!({"userid": "synthetic-user-id", "tokenid": "token"}),
        )],
    );
    let origin = server.server.origin("sync-fixture.invalid");
    let cfg_path = cli_pinned_config(dir.path(), &origin, &cert);
    let output = run(
        &[
            "login",
            "--config",
            cfg_path.to_str().unwrap(),
            "--credential-source",
            "environment",
            "--password-env",
            "AS_TEST_PW",
        ],
        &[
            ("ANYSHARE_SIGNIN_PUBLIC_KEY", key_path.to_str().unwrap()),
            ("AS_TEST_PW", "synthetic-password"),
            ("LOCALAPPDATA", dir.path().join("appdata").to_str().unwrap()),
        ],
        &[],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let reported: Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(reported, serde_json::json!({"authenticated": true}));
    assert_eq!(server.server.requests().len(), 1);
}

#[test]
fn login_test_requires_a_remote_root_before_any_network_work() {
    let dir = tempfile::tempdir().unwrap();
    let value = config_json(
        dir.path(),
        "https://sync.example.invalid",
        None,
        serde_json::json!({}),
    );
    let cfg_path = write_config(dir.path(), &value);
    let output = run(
        &[
            "login-test",
            "--config",
            cfg_path.to_str().unwrap(),
            "--credential-source",
            "environment",
            "--password-env",
            "AS_TEST_PW",
        ],
        &[("AS_TEST_PW", "synthetic-password")],
        &[],
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output),
        "Operation failed (ValueError); error details were omitted to protect credentials.\n"
    );
}

#[test]
fn missing_password_environment_variable_is_a_value_error() {
    let dir = tempfile::tempdir().unwrap();
    let value = config_json(
        dir.path(),
        "https://sync.example.invalid",
        Some("gns://synthetic-root"),
        serde_json::json!({}),
    );
    let cfg_path = write_config(dir.path(), &value);
    let output = run(
        &[
            "login-test",
            "--config",
            cfg_path.to_str().unwrap(),
            "--credential-source",
            "environment",
            "--password-env",
            "AS_TEST_MISSING",
        ],
        &[],
        &["AS_TEST_MISSING"],
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output),
        "Operation failed (ValueError); error details were omitted to protect credentials.\n"
    );
}

#[test]
fn daemon_starts_on_loopback_and_serves_health() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("core-data");
    let token_file = dir.path().join("core-token");
    let mut child = Command::new(BIN)
        .args([
            "daemon",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--token-file",
            token_file.to_str().unwrap(),
        ])
        .env("LOCALAPPDATA", dir.path().to_str().unwrap())
        .env_remove("ANYSHARE_CORE_PORT")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn daemon");
    let port_file = data_dir.join("core-port");
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut port = None;
    while Instant::now() < deadline {
        if let Ok(raw) = std::fs::read_to_string(&port_file) {
            if let Ok(parsed) = raw.trim().parse::<u16>() {
                if parsed != 0 {
                    port = Some(parsed);
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let port = port.expect("daemon should write core-port");
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect daemon");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    write!(
        stream,
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Contract-Version: 1\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{}", response);
    assert!(response.contains("\"contract_version\""), "{}", response);
    assert!(token_file.exists());
}
