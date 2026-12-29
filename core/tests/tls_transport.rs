mod support;

use anyshare_core::config::load_config;
use anyshare_core::http::build_client;
use std::sync::Mutex;
use std::time::Duration;
use support::*;

static ENV_MUTEX: Mutex<()> = Mutex::new(());

fn pinned_config_fixture(
    dir: &std::path::Path,
    origin: &str,
    cert: &TestCert,
) -> std::path::PathBuf {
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
fn pinned_origin_reaches_server_and_preserves_http_host() {
    let cert = generate_cert("sync-fixture.invalid");
    let server = TestServer::start(&cert, |_req| HttpResponse::text(200, "ok"));
    let origin = server.origin("sync-fixture.invalid");
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = pinned_config_fixture(dir.path(), &origin, &cert);
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let client = build_client(&cfg, Duration::from_secs(10)).unwrap();

    let response = client
        .get(&format!("{origin}/anonymous-read-only"))
        .send()
        .expect("pinned request must succeed");
    let status = response.status().as_u16();
    let body = response.text().unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, "ok");

    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "GET");
    assert_eq!(requests[0].target, "/anonymous-read-only");
    assert_eq!(
        requests[0].header("host"),
        Some(format!("sync-fixture.invalid:{}", server.port()).as_str())
    );
}

#[test]
fn different_leaf_is_rejected_before_any_http_request() {
    let server_cert = generate_cert("sync-fixture.invalid");
    let pinned_cert = generate_cert("sync-fixture.invalid");
    let server = TestServer::start(&server_cert, |_req| HttpResponse::text(200, "ok"));
    let origin = server.origin("sync-fixture.invalid");
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = pinned_config_fixture(dir.path(), &origin, &pinned_cert);
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let client = build_client(&cfg, Duration::from_secs(10)).unwrap();

    let result = client.get(&format!("{origin}/anonymous-read-only")).send();
    assert!(
        result.is_err(),
        "a different leaf certificate must be rejected"
    );
    assert!(server.requests().is_empty());
}

#[test]
fn pinned_leaf_change_reports_tls_pin_changed_before_any_http_request() {
    // Synthetic certificate rotation: same SAN, different leaf SHA-256.
    let original = generate_cert("sync-fixture.invalid");
    let rotated = generate_cert("sync-fixture.invalid");
    let server = TestServer::start(&rotated, |_req| HttpResponse::text(200, "ok"));
    let origin = server.origin("sync-fixture.invalid");
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = pinned_config_fixture(dir.path(), &origin, &original);
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let client = build_client(&cfg, Duration::from_secs(10)).unwrap();

    let error = client
        .get(&format!("{origin}/anonymous-read-only"))
        .send()
        .expect_err("rotated pinned certificate must be rejected");
    assert!(
        error.is_tls_pin_changed(),
        "expected tls_pin_changed, got {error:?}"
    );
    assert_eq!(
        anyshare_core::http::exception_name(&error),
        "TlsPinChangedError"
    );
    let pin = error
        .tls_pin_changed()
        .expect("pin change metadata missing");
    assert_eq!(pin.expected_sha256, original.sha256);
    assert_eq!(pin.observed_sha256, rotated.sha256);
    assert_ne!(pin.expected_sha256, pin.observed_sha256);
    assert!(
        pin.san_entries
            .iter()
            .any(|entry| entry == "sync-fixture.invalid"),
        "SAN entries missing observed hostname: {:?}",
        pin.san_entries
    );
    assert!(
        server.requests().is_empty(),
        "no HTTP request may reach a server with a changed pinned certificate"
    );
}

#[test]
fn certificate_san_mismatch_is_rejected() {
    let cert = generate_cert("sync-fixture.invalid");
    let server = TestServer::start(&cert, |_req| HttpResponse::text(200, "ok"));
    let origin = server.origin("other-fixture.invalid");
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = pinned_config_fixture(dir.path(), &origin, &cert);
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let client = build_client(&cfg, Duration::from_secs(10)).unwrap();

    let result = client.get(&format!("{origin}/anonymous-read-only")).send();
    assert!(
        result.is_err(),
        "a certificate with the wrong SAN must be rejected"
    );
    assert!(server.requests().is_empty());
}

#[test]
fn fingerprint_mismatch_is_rejected_when_client_is_created() {
    let cert = generate_cert("sync-fixture.invalid");
    let server = TestServer::start(&cert, |_req| HttpResponse::text(200, "ok"));
    let origin = server.origin("sync-fixture.invalid");
    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("leaf.pem");
    write_file(&cert_path, &cert.pem);
    let zero = "0".repeat(64);
    let value = config_json(
        dir.path(),
        &origin,
        Some("gns://synthetic-root"),
        pinned_extra(&cert_path, &zero),
    );
    let cfg_path = write_config(dir.path(), &value);
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let error = build_client(&cfg, Duration::from_secs(10))
        .expect_err("mismatched fingerprint must be rejected");
    assert!(
        error.to_string().contains("does not match"),
        "unexpected error: {error}"
    );
    assert!(server.requests().is_empty());
}

#[test]
fn tls_verification_cannot_be_disabled_or_mixed() {
    let cert = generate_cert("sync-fixture.invalid");
    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("leaf.pem");
    write_file(&cert_path, &cert.pem);
    let origin = "https://sync-fixture.invalid:443";

    // A pinned leaf and a CA bundle are mutually exclusive.
    let mut extra = pinned_extra(&cert_path, &cert.sha256);
    extra["ca_bundle"] = serde_json::Value::String(dir.path().join("ca.pem").display().to_string());
    let path = write_config(dir.path(), &config_json(dir.path(), origin, None, extra));
    let error = load_config(Some(&path)).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("configure either a CA bundle or a pinned leaf certificate, not both"),
        "unexpected error: {error}"
    );

    // There is no configuration switch that turns verification off.
    let mut extra = pinned_extra(&cert_path, &cert.sha256);
    extra["verify_tls"] = serde_json::Value::Bool(false);
    let path = write_config(dir.path(), &config_json(dir.path(), origin, None, extra));
    let error = load_config(Some(&path)).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("configuration contains unsupported fields"),
        "unexpected error: {error}"
    );
}

#[test]
fn self_signed_server_is_rejected_without_a_pin() {
    let cert = generate_cert("localhost");
    let server = TestServer::start(&cert, |_req| HttpResponse::text(200, "ok"));
    let origin = format!("https://localhost:{}", server.port());
    let dir = tempfile::tempdir().unwrap();
    let value = config_json(
        dir.path(),
        &origin,
        Some("gns://synthetic-root"),
        serde_json::json!({}),
    );
    let cfg_path = write_config(dir.path(), &value);
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let client = build_client(&cfg, Duration::from_secs(10)).unwrap();

    let result = client.get(&format!("{origin}/anonymous-read-only")).send();
    assert!(
        result.is_err(),
        "an unpinned self-signed server must be rejected"
    );
    let debug = format!("{:?}", result.err().unwrap());
    assert!(
        debug.contains("UnknownIssuer")
            || debug.contains("CertificateError")
            || debug.contains("certificate"),
        "expected a certificate error, got: {debug}"
    );
    assert!(server.requests().is_empty());
}

#[test]
fn environment_proxy_is_ignored_for_pinned_origin() {
    let _guard = ENV_MUTEX.lock().unwrap();
    let cert = generate_cert("sync-fixture.invalid");
    let server = TestServer::start(&cert, |_req| HttpResponse::text(200, "ok"));
    let origin = server.origin("sync-fixture.invalid");
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = pinned_config_fixture(dir.path(), &origin, &cert);
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let client = build_client(&cfg, Duration::from_secs(10)).unwrap();

    let keys = [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ];
    let saved: Vec<(&str, Option<String>)> =
        keys.iter().map(|k| (*k, std::env::var(k).ok())).collect();
    for key in keys {
        std::env::set_var(key, "http://127.0.0.1:1");
    }
    let result = client.get(&format!("{origin}/anonymous-read-only")).send();
    for (key, value) in saved {
        match value {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
    }
    let response = result.expect("pinned origin must ignore environment proxies");
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(server.requests().len(), 1);
}

#[test]
fn pinned_ca_signed_leaf_is_accepted_with_partial_chain() {
    let cert = generate_ca_signed_cert("sync-fixture.invalid");
    let server = TestServer::start(&cert, |_req| HttpResponse::text(200, "ok"));
    let origin = server.origin("sync-fixture.invalid");
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = pinned_config_fixture(dir.path(), &origin, &cert);
    let cfg = load_config(Some(&cfg_path)).unwrap();
    let client = build_client(&cfg, Duration::from_secs(10)).unwrap();
    let response = client
        .get(&format!("{origin}/anonymous-read-only"))
        .send()
        .expect("a pinned CA-signed leaf must be accepted as a partial-chain anchor");
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(response.text().unwrap(), "ok");
}
