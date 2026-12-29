mod support;

use anyshare_core::auth::EacSession;
use anyshare_core::config::load_config;
use base64::Engine as _;
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use support::*;

static ENV_MUTEX: Mutex<()> = Mutex::new(());

struct PubKeyGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    previous: Option<String>,
}

impl Drop for PubKeyGuard {
    fn drop(&mut self) {
        match &self.previous {
            Some(v) => std::env::set_var("ANYSHARE_SIGNIN_PUBLIC_KEY", v),
            None => std::env::remove_var("ANYSHARE_SIGNIN_PUBLIC_KEY"),
        }
    }
}

fn install_public_key(path: &Path) -> PubKeyGuard {
    let lock = ENV_MUTEX.lock().unwrap();
    let previous = std::env::var("ANYSHARE_SIGNIN_PUBLIC_KEY").ok();
    std::env::set_var("ANYSHARE_SIGNIN_PUBLIC_KEY", path);
    PubKeyGuard {
        _lock: lock,
        previous,
    }
}

fn rsa_key(dir: &Path) -> (RsaPrivateKey, PathBuf) {
    let key = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).expect("rsa key");
    let public = RsaPublicKey::from(&key);
    let pem = public.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).unwrap();
    let path = dir.join("signin-public.pem");
    write_file(&path, &pem);
    (key, path)
}

fn login_ok(token: &str) -> HttpResponse {
    HttpResponse::json(
        200,
        &serde_json::json!({"userid": "synthetic-user-id", "tokenid": token}),
    )
}

fn list_ok(dirs: Value, files: Value) -> HttpResponse {
    HttpResponse::json(
        200,
        &serde_json::json!({"data": {"dirs": dirs, "files": files}}),
    )
}

fn pinned_config(dir: &Path, origin: &str, cert: &TestCert, extra: Value) -> PathBuf {
    let cert_path = dir.join("leaf.pem");
    write_file(&cert_path, &cert.pem);
    let mut merged = pinned_extra(&cert_path, &cert.sha256);
    if let (Value::Object(dst), Value::Object(src)) = (&mut merged, extra) {
        for (k, v) in src {
            dst.insert(k, v);
        }
    }
    let value = config_json(dir, origin, Some("gns://synthetic-root"), merged);
    write_config(dir, &value)
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn eac_login_request_shape_and_session_headers() {
    let dir = tempfile::tempdir().unwrap();
    let (key, key_path) = rsa_key(dir.path());
    let _guard = install_public_key(&key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let server = SequenceServer::start(
        &cert,
        vec![
            login_ok("synthetic-session-token")
                .with_header("set-cookie", "SESSION=should-not-persist; Path=/"),
            list_ok(
                serde_json::json!([{"name": "child", "docid": "gns://child"}]),
                serde_json::json!([]),
            ),
            list_ok(serde_json::json!([]), serde_json::json!([])),
        ],
    );
    let origin = server.server.origin("sync-fixture.invalid");
    let cfg_path = pinned_config(dir.path(), &origin, &cert, serde_json::json!({}));
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let mut session = EacSession::new(cfg, "synthetic-password".to_string()).unwrap();

    let listing = block_on(async {
        session.authenticate().await.unwrap();
        let listing = session.list_dir("gns://synthetic-root").await.unwrap();
        session.list_dir("gns://synthetic-root").await.unwrap();
        listing
    });
    assert_eq!(listing["dirs"][0]["docid"], "gns://child");

    let requests = server.server.requests();
    assert_eq!(requests.len(), 3);
    let login = &requests[0];
    assert_eq!(login.method, "POST");
    assert_eq!(login.target, "/api/eacp/v1/auth1/getnew");
    assert_eq!(
        login.header("content-type"),
        Some("text/plain;charset=utf-8")
    );
    assert_eq!(login.header("user-agent"), Some("AnyShareBidirSync/0.1"));
    assert_eq!(login.header("authorization"), Some("Bearer null"));
    assert_eq!(login.header("cookie"), None);
    let payload = login.json();
    let keys: Vec<&String> = payload.as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), 3);
    assert!(payload.get("account").is_some());
    assert!(payload.get("deviceinfo").is_some());
    assert!(payload.get("password").is_some());
    assert_eq!(payload["account"], "synthetic-user");
    assert_eq!(payload["deviceinfo"], serde_json::json!({"ostype": 4}));
    let encrypted = base64::engine::general_purpose::STANDARD
        .decode(payload["password"].as_str().unwrap())
        .unwrap();
    assert_eq!(encrypted.len(), key.size());
    let decrypted = key
        .decrypt(rsa::Pkcs1v15Encrypt, &encrypted)
        .expect("password must be RSA encrypted");
    assert_eq!(decrypted, b"synthetic-password");
    assert!(!login.body_text().contains("synthetic-password"));

    for list in &requests[1..] {
        assert_eq!(list.method, "POST");
        assert_eq!(list.target, "/api/efshttp/v1/dir/list");
        assert_eq!(
            list.header("content-type"),
            Some("text/plain;charset=utf-8")
        );
        assert_eq!(list.header("user-agent"), Some("AnyShareBidirSync/0.1"));
        assert_eq!(
            list.header("authorization"),
            Some("Bearer synthetic-session-token")
        );
        assert_eq!(list.header("cookie"), None);
        assert_eq!(
            list.json(),
            serde_json::json!({"docid": "gns://synthetic-root"})
        );
    }
}

#[test]
fn eac_login_accepts_the_standard_data_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let (_key, key_path) = rsa_key(dir.path());
    let _guard = install_public_key(&key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let server = SequenceServer::start(
        &cert,
        vec![
            HttpResponse::json(
                200,
                &serde_json::json!({"data": {"userid": "synthetic-user-id", "tokenid": "enveloped-token"}}),
            ),
            list_ok(serde_json::json!([]), serde_json::json!([])),
        ],
    );
    let origin = server.server.origin("sync-fixture.invalid");
    let cfg_path = pinned_config(dir.path(), &origin, &cert, serde_json::json!({}));
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let mut session = EacSession::new(cfg, "synthetic-password".to_string()).unwrap();

    block_on(async {
        session.authenticate().await.unwrap();
        session.list_dir("gns://synthetic-root").await.unwrap();
    });
    let requests = server.server.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].header("authorization"),
        Some("Bearer enveloped-token")
    );
}

#[test]
fn failed_eac_login_is_rejected_without_exposing_response_body() {
    let dir = tempfile::tempdir().unwrap();
    let (_key, key_path) = rsa_key(dir.path());
    let _guard = install_public_key(&key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let server = SequenceServer::start(
        &cert,
        vec![HttpResponse::json(
            200,
            &serde_json::json!({"issucceed": false, "message": "synthetic-private-error"}),
        )],
    );
    let origin = server.server.origin("sync-fixture.invalid");
    let cfg_path = pinned_config(dir.path(), &origin, &cert, serde_json::json!({}));
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let mut session = EacSession::new(cfg, "synthetic-password".to_string()).unwrap();

    let error = block_on(async { session.authenticate().await }).unwrap_err();
    assert_eq!(error.python_name(), "RuntimeError");
    let message = error.to_string();
    assert!(
        message.contains("was rejected"),
        "unexpected error: {message}"
    );
    assert!(!message.contains("synthetic-private-error"));

    let diagnostics = session.diagnostics().join("\n");
    assert!(
        diagnostics.contains("phase=eac.validate_session"),
        "{diagnostics}"
    );
    assert!(diagnostics.contains("http_status=200"), "{diagnostics}");
    assert!(!diagnostics.contains("synthetic-private-error"));
    assert!(!diagnostics.contains("synthetic-password"));
}

#[test]
fn eac_transport_failure_diagnostics_only_show_phase_and_exception_types() {
    let dir = tempfile::tempdir().unwrap();
    let (_key, key_path) = rsa_key(dir.path());
    let _guard = install_public_key(&key_path);
    let cert = generate_cert("sync-fixture.invalid");
    // Reserve a port and close it so the connection is refused.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let origin = format!("https://sync-fixture.invalid:{port}");
    let cfg_path = pinned_config(dir.path(), &origin, &cert, serde_json::json!({}));
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let mut session = EacSession::new(cfg, "synthetic-private-marker".to_string()).unwrap();

    let error = block_on(async { session.authenticate().await }).unwrap_err();
    let diagnostics = session.diagnostics().join("\n");
    assert!(
        diagnostics.contains("phase=eac.login_request"),
        "{diagnostics}"
    );
    assert!(
        diagnostics.contains("exceptions=ConnectionError"),
        "{diagnostics}"
    );
    assert!(diagnostics.contains("http_status=none"), "{diagnostics}");
    assert!(!diagnostics.contains("synthetic-private-marker"));
    assert!(!format!("{error:?}").contains("synthetic-private-marker"));
}

#[test]
fn auth_recovery_performs_one_fresh_eac_login() {
    let dir = tempfile::tempdir().unwrap();
    let (_key, key_path) = rsa_key(dir.path());
    let _guard = install_public_key(&key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let server = SequenceServer::start(
        &cert,
        vec![
            login_ok("old-token"),
            HttpResponse::json(401, &serde_json::json!({"error": "unauthorized"})),
            login_ok("new-token"),
            list_ok(
                serde_json::json!([{"docid": "gns://child"}]),
                serde_json::json!([]),
            ),
        ],
    );
    let origin = server.server.origin("sync-fixture.invalid");
    let cfg_path = pinned_config(dir.path(), &origin, &cert, serde_json::json!({}));
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let mut session = EacSession::new(cfg, "synthetic-password".to_string()).unwrap();

    let listing = block_on(async {
        session.authenticate().await.unwrap();
        session.list_dir("gns://synthetic-root").await.unwrap()
    });
    assert_eq!(listing["dirs"][0]["docid"], "gns://child");

    let requests = server.server.requests();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[0].target, "/api/eacp/v1/auth1/getnew");
    assert_eq!(requests[0].header("authorization"), Some("Bearer null"));
    assert_eq!(requests[1].target, "/api/efshttp/v1/dir/list");
    assert_eq!(
        requests[1].header("authorization"),
        Some("Bearer old-token")
    );
    assert_eq!(requests[2].target, "/api/eacp/v1/auth1/getnew");
    assert_eq!(requests[2].header("authorization"), Some("Bearer null"));
    assert_eq!(requests[3].target, "/api/efshttp/v1/dir/list");
    assert_eq!(
        requests[3].header("authorization"),
        Some("Bearer new-token")
    );
    assert!(session.diagnostics().is_empty());
}

#[test]
fn second_unauthorized_response_is_not_retried_again() {
    let dir = tempfile::tempdir().unwrap();
    let (_key, key_path) = rsa_key(dir.path());
    let _guard = install_public_key(&key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let server = SequenceServer::start(
        &cert,
        vec![
            login_ok("old-token"),
            HttpResponse::json(401, &serde_json::json!({"error": "unauthorized"})),
            login_ok("new-token"),
            HttpResponse::json(401, &serde_json::json!({"error": "unauthorized"})),
        ],
    );
    let origin = server.server.origin("sync-fixture.invalid");
    let cfg_path = pinned_config(dir.path(), &origin, &cert, serde_json::json!({}));
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let mut session = EacSession::new(cfg, "synthetic-password".to_string()).unwrap();

    let error = block_on(async {
        session.authenticate().await.unwrap();
        session.list_dir("gns://synthetic-root").await.unwrap_err()
    });
    assert_eq!(error.python_name(), "RuntimeError");
    assert!(error.to_string().contains("non-success status"));
    let requests = server.server.requests();
    assert_eq!(requests.len(), 4);
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.target == "/api/eacp/v1/auth1/getnew")
            .count(),
        2
    );
}

#[test]
fn directory_listing_validates_arrays_and_responses() {
    let dir = tempfile::tempdir().unwrap();
    let (_key, key_path) = rsa_key(dir.path());
    let _guard = install_public_key(&key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let server = SequenceServer::start(
        &cert,
        vec![
            login_ok("token"),
            HttpResponse::json(
                200,
                &serde_json::json!({"data": {"dirs": "not-an-array", "files": []}}),
            ),
            HttpResponse::json(200, &serde_json::json!({"data": []})),
            HttpResponse::json(200, &serde_json::json!({"data": {}})),
        ],
    );
    let origin = server.server.origin("sync-fixture.invalid");
    let cfg_path = pinned_config(dir.path(), &origin, &cert, serde_json::json!({}));
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let mut session = EacSession::new(cfg, "synthetic-password".to_string()).unwrap();

    block_on(async {
        session.authenticate().await.unwrap();
        let invalid = session.list_dir("gns://synthetic-root").await.unwrap_err();
        assert!(invalid.to_string().contains("invalid entries"));
        let unexpected = session.list_dir("gns://synthetic-root").await.unwrap_err();
        assert!(unexpected.to_string().contains("unexpected response"));
        let empty = session.list_dir("gns://synthetic-root").await.unwrap();
        assert_eq!(empty["dirs"], serde_json::json!([]));
        assert_eq!(empty["files"], serde_json::json!([]));
    });
}

fn web_oauth_login_responses() -> Vec<HttpResponse> {
    let next_data = serde_json::json!({
        "props": {"pageProps": {
            "challenge": "challenge-1",
            "csrftoken": "csrf-1",
            "device": {"name": "web", "client_type": "web"}
        }}
    });
    let html = format!(
        r#"<html><script id="__NEXT_DATA__" type="application/json">{next_data}</script></html>"#
    );
    vec![
        HttpResponse::text(302, "")
            .with_header("location", "/oauth2/authorize?challenge=challenge-1"),
        HttpResponse::text(302, "").with_header("location", "/oauth2/signin?challenge=challenge-1"),
        HttpResponse::text(200, html),
        HttpResponse::json(
            200,
            &serde_json::json!({"redirect": "/oauth2/verifier?code=code-1"}),
        ),
        HttpResponse::text(302, "")
            .with_header("location", "/oauth2/consent?consent_verifier=consent-1"),
        HttpResponse::text(302, "").with_header(
            "location",
            "/oauth2/consent/verifier?consent_verifier=consent-1",
        ),
        HttpResponse::text(302, "").with_header("location", "/oauth2/callback?code=code-1&state=s"),
        HttpResponse::text(200, "ok").with_header(
            "set-cookie",
            "client.oauth2_token=web-session-token; Path=/",
        ),
    ]
}

#[test]
fn web_oauth_synthetic_login_and_directory_listing() {
    let dir = tempfile::tempdir().unwrap();
    let (_key, key_path) = rsa_key(dir.path());
    let _guard = install_public_key(&key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let mut responses = web_oauth_login_responses();
    responses.push(list_ok(
        serde_json::json!([{"name": "web-child", "docid": "gns://web-child"}]),
        serde_json::json!([]),
    ));
    let server = SequenceServer::start(&cert, responses);
    let origin = server.server.origin("sync-fixture.invalid");
    let cfg_path = pinned_config(
        dir.path(),
        &origin,
        &cert,
        serde_json::json!({"auth_mode": "web-oauth"}),
    );
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let mut session = EacSession::new(cfg, "synthetic-password".to_string()).unwrap();

    let listing = block_on(async {
        session.authenticate().await.unwrap();
        session.list_dir("gns://synthetic-root").await.unwrap()
    });
    assert_eq!(listing["dirs"][0]["docid"], "gns://web-child");

    let requests = server.server.requests();
    assert_eq!(requests.len(), 9);
    assert_eq!(
        requests[0].target,
        "/anyshare/oauth2/login?lang=zh-cn&redirect=%2Fanyshare%2Fzh-cn%2Fhomepage"
    );
    assert_eq!(
        requests[1].target,
        "/oauth2/authorize?challenge=challenge-1"
    );
    assert_eq!(requests[3].target, "/oauth2/signin");
    assert_eq!(requests[3].header("content-type"), Some("application/json"));
    let submitted = requests[3].json();
    assert_eq!(submitted["_csrf"], "csrf-1");
    assert_eq!(submitted["account"], "synthetic-user");
    assert_eq!(submitted["challenge"], "challenge-1");
    assert!(submitted["password"].as_str().unwrap().len() > 32);
    assert_eq!(requests[8].target, "/api/efast/v1/dir/list");
    assert_eq!(
        requests[8].header("authorization"),
        Some("Bearer web-session-token")
    );
    assert_eq!(
        requests[8].json(),
        serde_json::json!({"docid": "gns://synthetic-root"})
    );
}

#[test]
fn web_oauth_remote_file_operations_use_web_routes_and_shapes() {
    let dir = tempfile::tempdir().unwrap();
    let (_key, key_path) = rsa_key(dir.path());
    let _guard = install_public_key(&key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let mut responses = web_oauth_login_responses();
    responses.extend([
        HttpResponse::json(200, &serde_json::json!({"match": false})),
        HttpResponse::json(
            200,
            &serde_json::json!({"data": {
                "docid": "gns://uploaded",
                "rev": "rev-1",
                "authrequest": ["POST", "/upload-target", [
                    "key:uploads/object",
                    "AWSAccessKeyId: synthetic-access",
                    "Content-Type: text/plain",
                    "Policy: synthetic-policy",
                    "Signature: synthetic-signature"
                ]]
            }}),
        ),
        HttpResponse::text(200, "upload-ok"),
        HttpResponse::json(
            200,
            &serde_json::json!({"data": {"docid": "gns://uploaded"}}),
        ),
        HttpResponse::json(
            200,
            &serde_json::json!({"data": {"authrequest": [
                "GET", "/download-target", ["Authorization: bearer download-token"]
            ]}}),
        ),
        HttpResponse::text(200, "downloaded-body"),
        HttpResponse::json(
            200,
            &serde_json::json!([{"docid": "gns://lib", "name": "Lib"}]),
        ),
    ]);
    let server = SequenceServer::start(&cert, responses);
    let origin = server.server.origin("sync-fixture.invalid");
    let cfg_path = pinned_config(
        dir.path(),
        &origin,
        &cert,
        serde_json::json!({"auth_mode": "web-oauth"}),
    );
    let endpoint = anyshare_core::anyendpoint::AnyShareEndpoint::new(
        load_config(Some(&cfg_path)).unwrap(),
        "gns://synthetic-root",
        Some("synthetic-password".to_string()),
        Some(dir.path().to_path_buf()),
    )
    .unwrap();
    endpoint.authenticate().unwrap();
    let docid = endpoint
        .upload_bytes("gns://synthetic-root", "note.txt", b"hello", 0)
        .unwrap();
    assert_eq!(docid, "gns://uploaded");
    let bytes = endpoint
        .download_file("gns://synthetic-root", "note.txt", "rev-1")
        .unwrap();
    assert_eq!(bytes, b"downloaded-body");
    let libraries = endpoint.list_libraries().unwrap();
    assert_eq!(
        libraries,
        vec![("Lib".to_string(), "gns://lib".to_string())]
    );

    let requests = server.server.requests();
    assert_eq!(requests[8].target, "/api/efast/v1/file/predupload");
    assert_eq!(
        requests[8].header("authorization"),
        Some("Bearer web-session-token")
    );
    assert_eq!(requests[9].target, "/api/efast/v1/file/osbeginupload");
    let begin = requests[9].json();
    assert_eq!(begin["ondup"], 1);
    assert_eq!(begin["reqmethod"], "POST");
    assert!(begin.get("reqhost").is_none());
    assert!(begin.get("usehttps").is_none());
    assert!(begin.get("csflevel").is_none());
    assert_eq!(requests[10].target, "/upload-target");
    assert!(requests[10]
        .header("content-type")
        .unwrap()
        .starts_with("multipart/form-data; boundary="));
    assert_eq!(requests[11].target, "/api/efast/v1/file/osendupload");
    assert_eq!(
        requests[11].json(),
        serde_json::json!({"docid": "gns://uploaded", "rev": "rev-1", "csflevel": 5})
    );
    assert_eq!(requests[12].target, "/api/efast/v1/file/osdownload");
    assert_eq!(
        requests[12].json(),
        serde_json::json!({"docid": "gns://synthetic-root", "authtype": "", "savename": "note.txt", "usehttps": true, "rev": "rev-1"})
    );
    assert_eq!(requests[13].target, "/download-target");
    assert_eq!(
        requests[13].header("authorization"),
        Some("bearer download-token")
    );
    assert_eq!(requests[14].target, "/api/efast/v1/owned-doc-lib");
}
