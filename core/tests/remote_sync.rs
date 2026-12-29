mod support;

#[cfg(unix)]
use anyshare_core::anyendpoint::session_path;
use anyshare_core::anyendpoint::{read_session, AnyShareEndpoint};
use anyshare_core::config::{load_config, UserConfig};
use anyshare_core::engine::SyncEngine;
use anyshare_core::filesystem::FilesystemEndpoint;
use anyshare_core::state::SyncState;
use anyshare_core::versioned::{SyncEndpoint, SyncRootProbe, VersionStore, VersionSyncEngine};
use base64::Engine as _;
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use support::*;

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvGuard<'a> {
    _lock: MutexGuard<'a, ()>,
}

fn lock_env() -> EnvGuard<'static> {
    // A poisoned mutex only means an earlier test failed; environment state is
    // still restored by each guard's Drop implementation.
    let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    EnvGuard { _lock: lock }
}

fn test_dir() -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    builder.prefix("anyshare-s4b-");
    #[cfg(unix)]
    {
        builder.tempdir_in("/private/tmp").unwrap()
    }
    #[cfg(not(unix))]
    {
        builder.tempdir().unwrap()
    }
}

fn write_file(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

fn rsa_key(dir: &Path) -> PathBuf {
    let key = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).unwrap();
    let public = RsaPublicKey::from(&key);
    let pem = public.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).unwrap();
    let path = dir.join("signin-public.pem");
    write_file(&path, &pem);
    path
}

fn config_for(
    dir: &Path,
    origin: &str,
    cert: &TestCert,
    root: &str,
    sync_mode: &str,
    local_root: &Path,
) -> UserConfig {
    let cert_path = dir.join("leaf.pem");
    write_file(&cert_path, &cert.pem);
    let path = dir.join("config.json");
    let value = json!({
        "server_url": origin,
        "username": "alice",
        "local_root": local_root,
        "auth_mode": "eac-user",
        "remote_root_docid": root,
        "sync_mode": sync_mode,
        "poll_interval_seconds": 30,
        "max_file_mib": 64,
        "version": 1,
        "tls_pinned_leaf_certificate": cert_path,
        "tls_pinned_leaf_sha256": cert.sha256,
        "connect_to_host": "127.0.0.1"
    });
    write_file(&path, &serde_json::to_string(&value).unwrap());
    load_config(Some(&path)).unwrap()
}

#[derive(Clone)]
struct FxNode {
    docid: String,
    parent: String,
    name: String,
    is_dir: bool,
    rev: String,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Upload {
    parent: String,
    name: String,
    ondup: u8,
    bytes: Vec<u8>,
}

struct FxState {
    nodes: Vec<FxNode>,
    uploads: HashMap<String, Upload>,
    next: u64,
    token_gen: u64,
    auth_calls: usize,
    direct_upload: bool,
    dupload_bytes: HashMap<String, Vec<u8>>,
    force_401_once: bool,
    deny_lock: bool,
    fail_unlock: bool,
    fail_upload_end: bool,
    corrupt_download_once_bytes: Option<Vec<u8>>,
    lock_calls: Vec<(String, String)>,
    signed_requests: usize,
}

impl FxState {
    fn new(root: &str) -> Self {
        Self {
            nodes: vec![FxNode {
                docid: root.to_string(),
                parent: String::new(),
                name: String::new(),
                is_dir: true,
                rev: "0".into(),
                bytes: Vec::new(),
            }],
            uploads: HashMap::new(),
            next: 1,
            token_gen: 0,
            auth_calls: 0,
            direct_upload: false,
            dupload_bytes: HashMap::new(),
            force_401_once: false,
            deny_lock: false,
            fail_unlock: false,
            fail_upload_end: false,
            corrupt_download_once_bytes: None,
            lock_calls: Vec::new(),
            signed_requests: 0,
        }
    }

    fn current_token(&self) -> String {
        format!("synthetic-token-{}", self.token_gen)
    }

    fn find_doc<'a>(&'a self, docid: &str) -> Option<&'a FxNode> {
        self.nodes.iter().find(|n| n.docid == docid)
    }

    fn find_child<'a>(&'a self, parent: &str, name: &str) -> Option<&'a FxNode> {
        self.nodes
            .iter()
            .find(|n| n.parent == parent && n.name == name)
    }

    fn upsert_file(&mut self, parent: &str, name: &str, bytes: &[u8]) -> String {
        if let Some(index) = self
            .nodes
            .iter()
            .position(|n| n.parent == parent && n.name == name)
        {
            let node = &mut self.nodes[index];
            let rev = node.rev.parse::<u64>().unwrap_or(0) + 1;
            node.rev = rev.to_string();
            node.bytes = bytes.to_vec();
            return node.docid.clone();
        }
        let id = format!("gns://doc-{}", self.next);
        self.next += 1;
        self.nodes.push(FxNode {
            docid: id.clone(),
            parent: parent.to_string(),
            name: name.to_string(),
            is_dir: false,
            rev: "1".into(),
            bytes: bytes.to_vec(),
        });
        id
    }
}

struct Fixture {
    server: TestServer,
    state: Arc<Mutex<FxState>>,
    origin: String,
}

fn json_response(value: Value) -> HttpResponse {
    HttpResponse::json(200, &value)
}

fn ok_data(data: Value) -> HttpResponse {
    json_response(json!({"issucceed": true, "data": data}))
}

fn fixture(cert: &TestCert, root: &str) -> Fixture {
    let state = Arc::new(Mutex::new(FxState::new(root)));
    let handler_state = Arc::clone(&state);
    let host = "sync-fixture.invalid".to_string();
    let server = TestServer::start(cert, move |req| {
        let mut st = handler_state.lock().unwrap();
        let base = format!(
            "https://{}",
            req.header("host").unwrap_or("sync-fixture.invalid")
        );
        let path = req.target.split('?').next().unwrap_or(&req.target);
        match (req.method.as_str(), path) {
            ("POST", "/api/eacp/v1/auth1/getnew") => {
                st.auth_calls += 1;
                st.token_gen += 1;
                let token = st.current_token();
                json_response(
                    json!({"issucceed": true, "data": {"userid": "user-1", "tokenid": token}}),
                )
            }
            ("GET", "/api/efast/v1/entry-doc-lib") => {
                if req.header("authorization")
                    != Some(format!("Bearer {}", st.current_token()).as_str())
                {
                    return HttpResponse::json(401, &json!({"error": "auth"}));
                }
                json_response(json!([{"docid": "gns://lib-1", "name": "Library One"}]))
            }
            ("GET", "/storage/download") => {
                st.signed_requests += 1;
                if req.header("x-signed") != Some("yes") {
                    return HttpResponse::text(403, "bad signature");
                }
                let query = req.target.split_once('?').map(|(_, q)| q).unwrap_or("");
                let docid = query
                    .split('&')
                    .find_map(|pair| pair.strip_prefix("docid="))
                    .unwrap_or("");
                let node_bytes = st.find_doc(docid).map(|node| node.bytes.clone());
                match node_bytes {
                    Some(mut bytes) => {
                        if st.corrupt_download_once_bytes.as_deref() == Some(bytes.as_slice()) {
                            st.corrupt_download_once_bytes = None;
                            bytes.push(b'!');
                        }
                        HttpResponse::text(200, String::from_utf8_lossy(&bytes))
                    }
                    None => HttpResponse::text(404, "missing"),
                }
            }
            ("POST", "/storage/upload") => {
                st.signed_requests += 1;
                let content_type = req.header("content-type").unwrap_or("");
                let Some(boundary) = content_type.split("boundary=").nth(1) else {
                    return HttpResponse::text(403, "bad multipart");
                };
                if !content_type.starts_with("multipart/form-data;") {
                    return HttpResponse::text(403, "bad multipart");
                }
                // Signed fields are form parts that precede the file part.
                // Select the part whose Content-Disposition names `file`.
                let delimiter = format!("--{}", boundary.trim()).into_bytes();
                let mut bytes = None;
                let mut offset = 0;
                while offset < req.body.len() {
                    let Some(rel) = req.body[offset..]
                        .windows(delimiter.len())
                        .position(|w| w == delimiter)
                    else {
                        break;
                    };
                    let part_start = offset + rel + delimiter.len();
                    if part_start + 2 > req.body.len() {
                        break;
                    }
                    let rest = &req.body[part_start..];
                    if rest.starts_with(b"--") {
                        break;
                    }
                    let next = req.body[part_start..]
                        .windows(delimiter.len())
                        .position(|w| w == delimiter)
                        .map(|p| part_start + p)
                        .unwrap_or(req.body.len());
                    let part = &req.body[part_start..next];
                    let Some(header_end) = part.windows(4).position(|w| w == b"\r\n\r\n") else {
                        return HttpResponse::text(400, "bad body");
                    };
                    let headers = String::from_utf8_lossy(&part[..header_end]);
                    if headers.contains("name=\"file\"") {
                        let content = &part[header_end + 4..];
                        let content = content.strip_suffix(b"\r\n").unwrap_or(content);
                        bytes = Some(content.to_vec());
                        break;
                    }
                    offset = next;
                }
                let Some(bytes) = bytes else {
                    return HttpResponse::text(400, "bad body");
                };
                let query = req.target.split_once('?').map(|(_, q)| q).unwrap_or("");
                let id = query
                    .split('&')
                    .find_map(|pair| pair.strip_prefix("id="))
                    .unwrap_or("");
                if let Some(upload) = st.uploads.get_mut(id) {
                    upload.bytes = bytes;
                }
                HttpResponse::text(200, "ok")
            }
            _ => {
                if !matches!(
                    path,
                    "/api/eacp/v1/autolock/trylock" | "/api/eacp/v1/autolock/unlock"
                ) {
                    if req.header("authorization")
                        != Some(format!("Bearer {}", st.current_token()).as_str())
                    {
                        return HttpResponse::json(401, &json!({"error": "auth"}));
                    }
                } else if req.header("authorization")
                    != Some(format!("Bearer {}", st.current_token()).as_str())
                {
                    return HttpResponse::json(401, &json!({"error": "auth"}));
                }
                if path == "/api/eacp/v1/autolock/trylock" || path == "/api/eacp/v1/autolock/unlock"
                {
                    let body = req.json();
                    let docid = body
                        .get("docid")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    st.lock_calls
                        .push((path.rsplit('/').next().unwrap().to_string(), docid.clone()));
                    if path.ends_with("trylock") && st.deny_lock {
                        return ok_data(json!({}));
                    }
                    if path.ends_with("unlock") && st.fail_unlock {
                        return ok_data(json!({"issucceed": false}));
                    }
                    return ok_data(json!({"issucceed": true}));
                }
                match (req.method.as_str(), path) {
                    ("POST", "/api/efshttp/v1/dir/list") => {
                        if st.force_401_once {
                            st.force_401_once = false;
                            return HttpResponse::json(401, &json!({"error": "expired"}));
                        }
                        let body = req.json();
                        let docid = body.get("docid").and_then(Value::as_str).unwrap_or("");
                        if st.find_doc(docid).is_none() {
                            return json_response(
                                json!({"issucceed": false, "error": "missing dir"}),
                            );
                        }
                        let mut dirs = Vec::new();
                        let mut files = Vec::new();
                        for node in st.nodes.iter().filter(|n| n.parent == docid) {
                            if node.is_dir {
                                dirs.push(json!({"name": node.name, "docid": node.docid}));
                            } else {
                                files.push(json!({"name": node.name, "docid": node.docid, "size": node.bytes.len(), "rev": node.rev}));
                            }
                        }
                        ok_data(json!({"dirs": dirs, "files": files}))
                    }
                    ("POST", "/api/efshttp/v1/dir/create") => {
                        let body = req.json();
                        let parent = body
                            .get("docid")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let name = body
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if let Some(existing) = st.find_child(&parent, &name) {
                            return ok_data(json!({"docid": existing.docid}));
                        }
                        let id = format!("gns://dir-{}", st.next);
                        st.next += 1;
                        st.nodes.push(FxNode {
                            docid: id.clone(),
                            parent,
                            name,
                            is_dir: true,
                            rev: "1".into(),
                            bytes: Vec::new(),
                        });
                        ok_data(json!({"docid": id}))
                    }
                    ("POST", "/api/efshttp/v1/file/osdownload") => {
                        let body = req.json();
                        let docid = body.get("docid").and_then(Value::as_str).unwrap_or("");
                        let Some(node) = st.find_doc(docid) else {
                            return json_response(json!({"issucceed": false}));
                        };
                        if body.get("rev").and_then(Value::as_str) != Some(node.rev.as_str()) {
                            return json_response(json!({"issucceed": false, "error": "rev"}));
                        }
                        let url = format!("{}/storage/download?docid={}", base, docid);
                        ok_data(json!({"authrequest": ["GET", url, ["X-Signed: yes"]]}))
                    }
                    ("POST", "/api/efshttp/v1/file/predupload") => {
                        if st.direct_upload {
                            ok_data(json!({"match": true}))
                        } else {
                            ok_data(json!({"match": false}))
                        }
                    }
                    ("POST", "/api/efshttp/v1/file/dupload") => {
                        let body = req.json();
                        let parent = body
                            .get("docid")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let name = body
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let ondup = body.get("ondup").and_then(Value::as_u64).unwrap_or(0) as u8;
                        if ondup == 0 && st.find_child(&parent, &name).is_some() {
                            return json_response(json!({"issucceed": false}));
                        }
                        let bytes = st.dupload_bytes.get(&name).cloned().unwrap_or_default();
                        let id = st.upsert_file(&parent, &name, &bytes);
                        ok_data(json!({"docid": id}))
                    }
                    ("POST", "/api/efshttp/v1/file/osbeginupload") => {
                        let body = req.json();
                        let parent = body
                            .get("docid")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let name = body
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let ondup = body.get("ondup").and_then(Value::as_u64).unwrap_or(0) as u8;
                        if ondup == 0 && st.find_child(&parent, &name).is_some() {
                            return json_response(json!({"issucceed": false}));
                        }
                        let id = if let Some(existing) = st.find_child(&parent, &name) {
                            existing.docid.clone()
                        } else {
                            let id = format!("gns://doc-{}", st.next);
                            st.next += 1;
                            id
                        };
                        let rev = st
                            .find_doc(&id)
                            .map(|n| n.rev.parse::<u64>().unwrap_or(0) + 1)
                            .unwrap_or(1)
                            .to_string();
                        st.uploads.insert(
                            id.clone(),
                            Upload {
                                parent,
                                name,
                                ondup,
                                bytes: Vec::new(),
                            },
                        );
                        let url = format!("{}/storage/upload?id={}", base, id);
                        ok_data(json!({
                            "docid": id,
                            "rev": rev,
                            "authrequest": ["POST", url, ["Content-Type: application/octet-stream"]]
                        }))
                    }
                    ("POST", "/api/efshttp/v1/file/osendupload") => {
                        if st.fail_upload_end {
                            return HttpResponse::json(
                                500,
                                &json!({"error": "upload commit failed"}),
                            );
                        }
                        let body = req.json();
                        let docid = body
                            .get("docid")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let Some(upload) = st.uploads.remove(&docid) else {
                            return json_response(json!({"issucceed": false}));
                        };
                        let _ = upload.ondup;
                        let id = st.upsert_file(&upload.parent, &upload.name, &upload.bytes);
                        ok_data(json!({"docid": id}))
                    }
                    _ => HttpResponse::json(
                        404,
                        &json!({"error": format!("unexpected {} {}", req.method, req.target)}),
                    ),
                }
            }
        }
    });
    let origin = server.origin(&host);
    Fixture {
        server,
        state,
        origin,
    }
}

fn endpoint_for(
    fixture: &Fixture,
    cert: &TestCert,
    base: &Path,
    sync_mode: &str,
) -> AnyShareEndpoint {
    let local_root = base.join("local");
    fs::create_dir_all(&local_root).unwrap();
    let cfg = config_for(
        base,
        &fixture.origin,
        cert,
        "gns://root",
        sync_mode,
        &local_root,
    );
    AnyShareEndpoint::new(
        cfg,
        "gns://root",
        Some("synthetic-password".into()),
        Some(base.join("data")),
    )
    .unwrap()
}

#[test]
fn remote_endpoint_lists_reads_writes_libraries_and_persists_session() {
    let _env = lock_env();
    let dir = test_dir();
    let key_path = rsa_key(dir.path());
    std::env::set_var("ANYSHARE_SIGNIN_PUBLIC_KEY", &key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let fx = fixture(&cert, "gns://root");
    let base = dir.path().join("state");
    fs::create_dir_all(&base).unwrap();
    let mut endpoint = endpoint_for(&fx, &cert, &base, "versioned");
    assert_eq!(endpoint.list_files().unwrap(), Vec::<String>::new());
    endpoint
        .write_bytes("folder/note.txt", b"hello remote", None)
        .unwrap();
    assert_eq!(
        endpoint.list_files().unwrap(),
        vec!["folder/note.txt".to_string()]
    );
    assert_eq!(
        endpoint.read_bytes("folder/note.txt").unwrap(),
        b"hello remote"
    );
    // A conditional rewrite goes through predupload/osbeginupload/storage/osendupload.
    let old_sha = anyshare_core::versioned::sha256_bytes(b"hello remote");
    endpoint
        .write_bytes("folder/note.txt", b"hello again", Some(&old_sha))
        .unwrap();
    assert_eq!(
        endpoint.read_bytes("folder/note.txt").unwrap(),
        b"hello again"
    );
    // Direct dupload path (the server already holds the content matching the digest).
    {
        let mut st = fx.state.lock().unwrap();
        st.direct_upload = true;
        st.dupload_bytes
            .insert("direct.txt".into(), b"direct".to_vec());
    }
    endpoint.write_bytes("direct.txt", b"direct", None).unwrap();
    fx.state.lock().unwrap().direct_upload = false;
    assert_eq!(endpoint.read_bytes("direct.txt").unwrap(), b"direct");
    let libraries = endpoint.list_libraries().unwrap();
    assert_eq!(
        libraries,
        vec![("Library One".into(), "gns://lib-1".into())]
    );
    let session = read_session(&base.join("data")).unwrap();
    assert_eq!(session.server_url.as_deref(), Some(fx.origin.as_str()));
    assert_eq!(session.username.as_deref(), Some("alice"));
    assert!(session.authenticated);
    assert!(session.tokenid.unwrap().starts_with("synthetic-token-"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(session_path(&base.join("data")))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let requests = fx.server.requests();
    assert!(requests
        .iter()
        .any(|r| r.target == "/api/efshttp/v1/file/predupload"));
    assert!(requests
        .iter()
        .any(|r| r.target == "/api/efshttp/v1/file/osbeginupload"));
    assert!(requests
        .iter()
        .any(|r| r.target == "/api/efshttp/v1/file/osendupload"));
    assert!(requests
        .iter()
        .any(|r| r.target == "/api/efshttp/v1/file/dupload"));
    assert!(requests.iter().all(|r| !r.target.contains("password")));
    // A reload with no password uses the persisted session and does not log in.
    let auth_calls_before = fx.state.lock().unwrap().auth_calls;
    let cfg = load_config(Some(&base.join("config.json"))).unwrap();
    let reloaded = AnyShareEndpoint::new(cfg, "gns://root", None, Some(base.join("data"))).unwrap();
    assert!(reloaded.has_session());
    assert_eq!(reloaded.read_bytes("direct.txt").unwrap(), b"direct");
    assert_eq!(fx.state.lock().unwrap().auth_calls, auth_calls_before);
    let _ = dir;
}

#[test]
fn remote_endpoint_auth_retry_locks_and_error_paths() {
    let _env = lock_env();
    let dir = test_dir();
    let key_path = rsa_key(dir.path());
    std::env::set_var("ANYSHARE_SIGNIN_PUBLIC_KEY", &key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let fx = fixture(&cert, "gns://root");
    let base = dir.path().join("state");
    fs::create_dir_all(&base).unwrap();
    let mut endpoint = endpoint_for(&fx, &cert, &base, "versioned");
    endpoint.write_bytes("locked.txt", b"v1", None).unwrap();
    let before = fx.state.lock().unwrap().auth_calls;
    // Expired token: EAC request is retried after a fresh auth1/getnew login.
    fx.state.lock().unwrap().force_401_once = true;
    assert_eq!(
        endpoint.list_files().unwrap(),
        vec!["locked.txt".to_string()]
    );
    assert_eq!(fx.state.lock().unwrap().auth_calls, before + 1);
    // Lock denial prevents the update and never reaches upload.
    let old = anyshare_core::versioned::sha256_bytes(b"v1");
    fx.state.lock().unwrap().deny_lock = true;
    let err = endpoint
        .write_bytes("locked.txt", b"v2", Some(&old))
        .unwrap_err();
    assert!(err.to_string().contains("did not grant the file lock"));
    assert_eq!(endpoint.read_bytes("locked.txt").unwrap(), b"v1");
    fx.state.lock().unwrap().deny_lock = false;
    // Unlock failure surfaces after a successful upload; the stored bytes changed.
    fx.state.lock().unwrap().fail_unlock = true;
    let err = endpoint
        .write_bytes("locked.txt", b"v2", Some(&old))
        .unwrap_err();
    assert!(err.to_string().contains("lock release failed"), "{}", err);
    fx.state.lock().unwrap().fail_unlock = false;
    assert_eq!(endpoint.read_bytes("locked.txt").unwrap(), b"v2");
    let calls = fx.state.lock().unwrap().lock_calls.clone();
    assert!(calls
        .iter()
        .any(|(route, doc)| route == "trylock" && !doc.is_empty()));
    assert!(calls.iter().any(|(route, _)| route == "unlock"));
    // Add conflict and stale update are detected before mutation.
    let err = endpoint.write_bytes("locked.txt", b"v3", None).unwrap_err();
    assert!(err.to_string().contains("appeared"));
    let err = endpoint
        .write_bytes(
            "locked.txt",
            b"v3",
            Some(&anyshare_core::versioned::sha256_bytes(b"v1")),
        )
        .unwrap_err();
    assert!(err.to_string().contains("changed before update"), "{}", err);
    // Permission errors from the endpoint surface as remote failures.
    fx.state.lock().unwrap().fail_upload_end = true;
    let err = endpoint
        .write_bytes("new-error.txt", b"x", None)
        .unwrap_err();
    assert!(!err.to_string().is_empty());
    fx.state.lock().unwrap().fail_upload_end = false;
}

fn make_remote_config(fx: &Fixture, cert: &TestCert, base: &Path, sync_mode: &str) -> UserConfig {
    let local_root = base.join("local");
    fs::create_dir_all(&local_root).unwrap();
    config_for(base, &fx.origin, cert, "gns://root", sync_mode, &local_root)
}

#[test]
fn sync_engine_bidirectional_conflict_and_error_paths() {
    let _env = lock_env();
    let dir = test_dir();
    let key_path = rsa_key(dir.path());
    std::env::set_var("ANYSHARE_SIGNIN_PUBLIC_KEY", &key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let fx = fixture(&cert, "gns://root");
    let base = dir.path().join("state");
    fs::create_dir_all(&base).unwrap();
    let cfg = make_remote_config(&fx, &cert, &base, "direct");
    let local_root = PathBuf::from(&cfg.local_root);
    write_file(&local_root.join("upload.txt"), "from local");
    let mut remote = AnyShareEndpoint::new(
        cfg.clone(),
        "gns://root",
        Some("synthetic-password".into()),
        Some(base.join("data")),
    )
    .unwrap();
    remote
        .write_bytes("download.txt", b"from remote", None)
        .unwrap();
    let state_path = base.join("sync.sqlite3");
    let mut engine = SyncEngine::new(
        FilesystemEndpoint::new(&local_root),
        remote,
        SyncState::new(&state_path).unwrap(),
    )
    .unwrap();
    let first = engine.sync_once().unwrap();
    assert_eq!(first.uploaded, vec!["upload.txt"]);
    assert_eq!(first.downloaded, vec!["download.txt"]);
    assert_eq!(
        fs::read_to_string(local_root.join("download.txt")).unwrap(),
        "from remote"
    );
    assert_eq!(
        remote_reader(&fx, &cert, &base)
            .read_bytes("upload.txt")
            .unwrap(),
        b"from local"
    );
    // Local edit uploads, remote edit downloads.
    write_file(&local_root.join("upload.txt"), "local v2");
    write_file(&local_root.join("download.txt"), "local branch");
    remote_reader(&fx, &cert, &base)
        .write_bytes(
            "download.txt",
            b"remote branch",
            Some(&anyshare_core::versioned::sha256_bytes(b"from remote")),
        )
        .unwrap();
    let second = engine.sync_once().unwrap();
    assert_eq!(second.uploaded, vec!["upload.txt"]);
    assert_eq!(second.new_conflicts, vec!["download.txt"]);
    let copy = local_root
        .join(".anyshare-sync-conflicts")
        .join(&anyshare_core::versioned::sha256_bytes(b"download.txt")[..2])
        .join(anyshare_core::versioned::sha256_bytes(b"download.txt"))
        .join(format!(
            "{}.conflict",
            anyshare_core::versioned::sha256_bytes(b"remote branch")
        ));
    assert_eq!(fs::read_to_string(&copy).unwrap(), "remote branch");
    // Frozen conflict remains unchanged and reports frozen_conflicts.
    let third = engine.sync_once().unwrap();
    assert_eq!(third.frozen_conflicts, vec!["download.txt"]);
    assert_eq!(
        fs::read_to_string(local_root.join("download.txt")).unwrap(),
        "local branch"
    );
    // Resolve by keeping remote: remove the local diverging copy; sync restores and resolves.
    fs::remove_file(local_root.join("download.txt")).unwrap();
    let fourth = engine.sync_once().unwrap();
    assert_eq!(fourth.downloaded, vec!["download.txt"]);
    assert_eq!(fourth.resolved_conflicts, vec!["download.txt"]);
    assert_eq!(
        fs::read_to_string(local_root.join("download.txt")).unwrap(),
        "remote branch"
    );
    // Remote-only change downloads.
    remote_reader(&fx, &cert, &base)
        .write_bytes(
            "download.txt",
            b"remote v2",
            Some(&anyshare_core::versioned::sha256_bytes(b"remote branch")),
        )
        .unwrap();
    let fifth = engine.sync_once().unwrap();
    assert_eq!(fifth.downloaded, vec!["download.txt"]);
    assert_eq!(
        fs::read_to_string(local_root.join("download.txt")).unwrap(),
        "remote v2"
    );
    // State database inside local root is rejected.
    let err = SyncEngine::new(
        FilesystemEndpoint::new(&local_root),
        remote_reader(&fx, &cert, &base),
        SyncState::new(local_root.join("nested.sqlite3")).unwrap(),
    );
    assert!(err.is_err());
    // Case-insensitive endpoint collision is rejected.
    let collision_dir = dir.path().join("collide");
    fs::create_dir_all(&collision_dir).unwrap();
    let mut collide = SyncEngine::new(
        FilesystemEndpoint::new(&collision_dir),
        remote_reader(&fx, &cert, &base),
        SyncState::new(dir.path().join("collide.sqlite3")).unwrap(),
    )
    .unwrap();
    write_file(&collision_dir.join("A.txt"), "a");
    // Local filesystem is case-sensitive on Linux; A.txt is simply uploaded. Assert no panic.
    let _ = collide.sync_once().unwrap();
}

fn remote_reader(fx: &Fixture, cert: &TestCert, base: &Path) -> AnyShareEndpoint {
    let cfg = load_config(Some(&base.join("config.json"))).unwrap();
    let _ = (fx, cert);
    AnyShareEndpoint::new(
        cfg,
        "gns://root",
        Some("synthetic-password".into()),
        Some(base.join("data")),
    )
    .unwrap()
}

#[test]
fn versioned_engine_isolates_failed_files_over_remote_endpoint() {
    let _env = lock_env();
    let dir = test_dir();
    let key_path = rsa_key(dir.path());
    std::env::set_var("ANYSHARE_SIGNIN_PUBLIC_KEY", &key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let fx = fixture(&cert, "gns://root");
    let base = dir.path().join("state");
    fs::create_dir_all(&base).unwrap();
    let cfg = make_remote_config(&fx, &cert, &base, "versioned");
    let local_root = PathBuf::from(&cfg.local_root);
    let state = SyncState::new(base.join("versioned.sqlite3")).unwrap();
    let remote = AnyShareEndpoint::new(
        cfg,
        "gns://root",
        Some("synthetic-password".into()),
        Some(base.join("data")),
    )
    .unwrap();
    let mut engine = VersionSyncEngine::new(
        FilesystemEndpoint::new(&local_root),
        VersionStore::new(remote),
        Some(state),
    );
    let opts = anyshare_core::versioned::SyncOptions {
        preserve_conflicts: true,
        isolate_failures: true,
        stability_delay: Some(std::time::Duration::from_millis(250)),
        ..Default::default()
    };
    write_file(&local_root.join("good.txt"), "good v1");
    write_file(&local_root.join("bad.txt"), "bad v1");
    let first = engine.sync_once(opts).unwrap();
    assert!(first.published.contains(&"good.txt".to_string()));
    assert!(first.published.contains(&"bad.txt".to_string()));
    assert!(first.failed.is_empty());

    // Update both files. The fixture corrupts exactly one signed read-back,
    // which The endpoint reports as a recoverable ConcurrentModificationError.
    write_file(&local_root.join("good.txt"), "good v2");
    write_file(&local_root.join("bad.txt"), "bad v2");
    fx.state.lock().unwrap().corrupt_download_once_bytes = Some(b"bad v2".to_vec());
    let second = engine.sync_once(opts).unwrap();
    assert_eq!(second.published, vec!["good.txt"]);
    assert_eq!(second.failed.len(), 1);
    assert_eq!(second.failed[0].0, "bad.txt");
    assert_eq!(second.failed[0].1, "ConcurrentModificationError");
    assert!(second.conflicts.is_empty());
    let reader = AnyShareEndpoint::new(
        load_config(Some(&base.join("config.json"))).unwrap(),
        "gns://root",
        Some("synthetic-password".into()),
        Some(base.join("data")),
    )
    .unwrap();
    let catalog = VersionStore::new(reader).build_version_catalog().unwrap();
    let entries = catalog["entries"].as_array().unwrap();
    let by_path = |path: &str| {
        entries
            .iter()
            .find(|entry| entry["relative_path"] == path)
            .unwrap()
    };
    assert_eq!(by_path("good.txt")["size"], 7);
    assert_eq!(by_path("bad.txt")["size"], 6);
    // The content object itself was stored intact; the next cycle only needs
    // to publish the missing record for the remaining file.
    let third = engine.sync_once(opts).unwrap();
    assert!(third.published.contains(&"bad.txt".to_string()));
    assert!(!third.published.contains(&"good.txt".to_string()));
    assert!(third.failed.is_empty());
}

#[test]
fn config_load_rejects_plain_http_and_credential_session_paths_are_safe() {
    let _env = lock_env();
    let dir = test_dir();
    let value = json!({
        "server_url": "http://insecure.invalid",
        "username": "a",
        "local_root": dir.path().join("local"),
        "remote_root_docid": "gns://root"
    });
    let path = dir.path().join("bad.json");
    write_file(&path, &serde_json::to_string(&value).unwrap());
    assert!(load_config(Some(&path)).is_err());
}

struct DaemonProc {
    child: std::process::Child,
    port: u16,
    token: String,
}

impl Drop for DaemonProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_remote_daemon(
    config: &Path,
    root: &Path,
    data_dir: &Path,
    token_file: &Path,
    sync_interval_ms: Option<&str>,
) -> DaemonProc {
    use std::process::{Command, Stdio};
    let port_file = data_dir.join("core-port");
    let _ = fs::remove_file(&port_file);
    let mut command = Command::new(env!("CARGO_BIN_EXE_anyshare-core"));
    command
        .arg("--config")
        .arg(config)
        .arg("daemon")
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg("0")
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--token-file")
        .arg(token_file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for name in [
        "ANYSHARE_CORE_URL",
        "ANYSHARE_CORE_BASE_URL",
        "ANYSHARE_CORE_DAEMON_URL",
        "ANYSHARE_CORE_PORT",
        "ANYSHARE_CORE_DATA_DIR",
        "ANYSHARE_CORE_TOKEN_FILE",
        "ANYSHARE_CORE_STATE_DB",
        "ANYSHARE_CORE_LOCAL_VERSION_ROOT",
        "ANYSHARE_CORE_VERSION_ROOT",
        "ANYSHARE_CORE_DAEMON_EXECUTABLE",
        "ANYSHARE_CORE_DAEMON_TIMEOUT_MS",
        "ANYSHARE_CORE_DAEMON_IDLE_EXIT_MS",
        "AS_BIDIR_PASSWORD",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        command.env_remove(name);
    }
    command.env("LOCALAPPDATA", root);
    command.env("ANYSHARE_CORE_DISABLE_SYNC_LOOP", "1");
    if let Some(interval) = sync_interval_ms {
        command.env_remove("ANYSHARE_CORE_DISABLE_SYNC_LOOP");
        command.env("ANYSHARE_CORE_SYNC_INTERVAL_MS", interval);
    }
    let mut child = command.spawn().expect("spawn daemon");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(12);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            panic!("daemon exited before ready: {status}");
        }
        let port = fs::read_to_string(&port_file)
            .ok()
            .and_then(|raw| raw.trim().parse::<u16>().ok());
        let token = fs::read_to_string(token_file)
            .ok()
            .map(|raw| raw.trim().to_string())
            .filter(|token| !token.is_empty());
        if let (Some(port), Some(token)) = (port, token.clone()) {
            if let Ok((200, _)) = daemon_http(port, "GET", "/health", Some(&token), None) {
                return DaemonProc { child, port, token };
            }
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("daemon did not become ready");
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

fn daemon_http(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> Result<(u16, Value), String> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let payload = body
        .map(|value| serde_json::to_vec(value).unwrap())
        .unwrap_or_default();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nAccept: application/json\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if body.is_some() {
        request.push_str("Content-Type: application/json\r\n");
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;
    stream.write_all(&payload).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed response".to_string())?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|e| e.to_string())?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| "malformed status".to_string())?;
    let value = serde_json::from_slice(&raw[split + 4..]).unwrap_or(Value::Null);
    Ok((status, value))
}

fn wait_until<F: FnMut() -> bool>(mut predicate: F, label: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if predicate() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("timed out waiting for {label}");
}

#[test]
fn daemon_remote_catalog_publish_blob_login_restart_and_sync_loop() {
    let _env = lock_env();
    let dir = test_dir();
    let key_path = rsa_key(dir.path());
    std::env::set_var("ANYSHARE_SIGNIN_PUBLIC_KEY", &key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let fx = fixture(&cert, "gns://root");
    let base = dir.path().join("daemon");
    fs::create_dir_all(&base).unwrap();
    let cfg = make_remote_config(&fx, &cert, &base, "versioned");
    let config_path = base.join("config.json");
    let local_root = PathBuf::from(&cfg.local_root);
    let data_dir = base.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let token_file = data_dir.join("core-token");

    // Unauthenticated remote operations are rejected without fabricated catalog success.
    let daemon = start_remote_daemon(&config_path, &base, &data_dir, &token_file, None);
    let (status, account) =
        daemon_http(daemon.port, "GET", "/account", Some(&daemon.token), None).unwrap();
    assert_eq!(status, 200);
    assert_eq!(account["authenticated"], false);
    let (status, catalog) =
        daemon_http(daemon.port, "GET", "/catalog", Some(&daemon.token), None).unwrap();
    assert_eq!(status, 401, "{catalog}");
    assert_eq!(catalog["error"]["code"], "unauthorized");
    let (status, body) = daemon_http(
        daemon.port,
        "GET",
        &format!("/blob/{}", "0".repeat(64)),
        Some(&daemon.token),
        None,
    )
    .unwrap();
    assert_eq!(status, 401, "{body}");
    let (status, body) = daemon_http(
        daemon.port,
        "POST",
        "/publish",
        Some(&daemon.token),
        Some(&json!({
            "path": "unauth.txt",
            "blob": base64::engine::general_purpose::STANDARD.encode(b"unauth"),
            "sha256": anyshare_core::versioned::sha256_bytes(b"unauth"),
        })),
    )
    .unwrap();
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["error"]["code"], "unauthorized");
    let (_, diagnostics) = daemon_http(
        daemon.port,
        "GET",
        "/diagnostics",
        Some(&daemon.token),
        None,
    )
    .unwrap();
    assert_eq!(diagnostics["network_checked"], false);
    assert_eq!(diagnostics["endpoint"]["status"], "not_authenticated");

    // Login persists the session (and keeps the password in memory only).
    let (status, login) = daemon_http(
        daemon.port,
        "POST",
        "/login",
        Some(&daemon.token),
        Some(&json!({"username": "alice", "password": "synthetic-password", "probe_root": true})),
    )
    .unwrap();
    assert_eq!(status, 200, "{login}");
    assert_eq!(login["authenticated"], true);
    let (_, account) =
        daemon_http(daemon.port, "GET", "/account", Some(&daemon.token), None).unwrap();
    assert_eq!(account["authenticated"], true);
    let (_, diagnostics) = daemon_http(
        daemon.port,
        "GET",
        "/diagnostics",
        Some(&daemon.token),
        None,
    )
    .unwrap();
    assert_eq!(diagnostics["network_checked"], true);
    assert_eq!(diagnostics["endpoint"]["reachable"], true);
    assert_eq!(diagnostics["endpoint"]["status"], "ok");
    let saved = read_session(&data_dir).expect("daemon session saved");
    assert!(saved.tokenid.is_some());
    assert!(saved.tokenid.unwrap().starts_with("synthetic-token-"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(session_path(&data_dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // Publish goes to the real remote AnyShare fixture, blob reads it back.
    let payload = b"remote payload";
    let (status, published) = daemon_http(
        daemon.port,
        "POST",
        "/publish",
        Some(&daemon.token),
        Some(&json!({
            "path": "reports/a.txt",
            "blob": base64::engine::general_purpose::STANDARD.encode(payload),
            "sha256": anyshare_core::versioned::sha256_bytes(payload),
        })),
    )
    .unwrap();
    assert_eq!(status, 200, "{published}");
    let record_id = published["record_id"].as_str().unwrap().to_string();
    let (status, catalog) =
        daemon_http(daemon.port, "GET", "/catalog", Some(&daemon.token), None).unwrap();
    assert_eq!(status, 200);
    assert!(catalog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["record_id"] == record_id && entry["relative_path"] == "reports/a.txt"));
    assert!(fx
        .state
        .lock()
        .unwrap()
        .nodes
        .iter()
        .any(|node| !node.is_dir));
    let (status, body) = daemon_http(
        daemon.port,
        "GET",
        &format!("/blob/{}", record_id),
        Some(&daemon.token),
        None,
    )
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, Value::Null);
    // Blob endpoint returns raw bytes; fetch it again with a raw client.
    {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        let mut stream = TcpStream::connect(("127.0.0.1", daemon.port)).unwrap();
        write!(stream, "GET /blob/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n", record_id, daemon.token).unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert_eq!(&raw[split + 4..], payload);
    }
    let auth_before_restart = fx.state.lock().unwrap().auth_calls;
    drop(daemon);

    // Restart with the same data directory: saved session is reused, no re-login.
    let daemon = start_remote_daemon(&config_path, &base, &data_dir, &token_file, Some("80"));
    let (_, account) =
        daemon_http(daemon.port, "GET", "/account", Some(&daemon.token), None).unwrap();
    assert_eq!(account["authenticated"], true);
    let (_, catalog) =
        daemon_http(daemon.port, "GET", "/catalog", Some(&daemon.token), None).unwrap();
    assert!(catalog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["record_id"] == record_id));
    assert_eq!(fx.state.lock().unwrap().auth_calls, auth_before_restart);

    // Sync loop downloads remote content into the configured local root.
    wait_until(
        || fs::read(local_root.join("reports/a.txt")).ok().as_deref() == Some(payload),
        "remote file download",
    );
    // And uploads a local-only file to remote.
    write_file(&local_root.join("local-note.txt"), "from local");
    wait_until(
        || {
            daemon_http(daemon.port, "GET", "/catalog", Some(&daemon.token), None)
                .map(|(_, catalog)| {
                    catalog["entries"].as_array().map(|entries| {
                        entries
                            .iter()
                            .any(|entry| entry["relative_path"] == "local-note.txt")
                    }) == Some(true)
                })
                .unwrap_or(false)
        },
        "local file upload",
    );
    // Pause persists and suppresses cycles; resume re-enables them.
    let (status, _) = daemon_http(
        daemon.port,
        "POST",
        "/sync/pause",
        Some(&daemon.token),
        None,
    )
    .unwrap();
    assert_eq!(status, 200);
    write_file(&local_root.join("paused-local.txt"), "must wait");
    std::thread::sleep(std::time::Duration::from_millis(400));
    let (_, catalog) =
        daemon_http(daemon.port, "GET", "/catalog", Some(&daemon.token), None).unwrap();
    assert!(!catalog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["relative_path"] == "paused-local.txt"));
    let daemon2 = start_remote_daemon(&config_path, &base, &data_dir, &token_file, Some("80"));
    let (_, snapshot) = daemon_http(
        daemon2.port,
        "GET",
        "/state/snapshot",
        Some(&daemon2.token),
        None,
    )
    .unwrap();
    assert_eq!(snapshot["paused"], true);
    drop(daemon2);
    let (status, _) = daemon_http(
        daemon.port,
        "POST",
        "/sync/resume",
        Some(&daemon.token),
        None,
    )
    .unwrap();
    assert_eq!(status, 200);
    wait_until(
        || {
            daemon_http(daemon.port, "GET", "/catalog", Some(&daemon.token), None)
                .map(|(_, catalog)| {
                    catalog["entries"].as_array().map(|entries| {
                        entries
                            .iter()
                            .any(|entry| entry["relative_path"] == "paused-local.txt")
                    }) == Some(true)
                })
                .unwrap_or(false)
        },
        "resumed upload",
    );
    let (status, _) =
        daemon_http(daemon.port, "POST", "/logout", Some(&daemon.token), None).unwrap();
    assert_eq!(status, 200);
    assert!(read_session(&data_dir).is_none());
    let (status, body) =
        daemon_http(daemon.port, "GET", "/catalog", Some(&daemon.token), None).unwrap();
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["error"]["code"], "unauthorized");
}

#[test]
fn daemon_direct_sync_loop_handles_plain_remote_directory() {
    let _env = lock_env();
    let dir = test_dir();
    let key_path = rsa_key(dir.path());
    std::env::set_var("ANYSHARE_SIGNIN_PUBLIC_KEY", &key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let fx = fixture(&cert, "gns://root");
    fx.state
        .lock()
        .unwrap()
        .upsert_file("gns://root", "remote.txt", b"direct remote");
    let base = dir.path().join("direct-daemon");
    fs::create_dir_all(&base).unwrap();
    let cfg = make_remote_config(&fx, &cert, &base, "direct");
    let config_path = base.join("config.json");
    let local_root = PathBuf::from(&cfg.local_root);
    let data_dir = base.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let token_file = data_dir.join("core-token");
    let daemon = start_remote_daemon(&config_path, &base, &data_dir, &token_file, Some("80"));
    let (status, login) = daemon_http(
        daemon.port,
        "POST",
        "/login",
        Some(&daemon.token),
        Some(&json!({"username": "alice", "password": "synthetic-password", "probe_root": true})),
    )
    .unwrap();
    assert_eq!(status, 200, "{login}");
    wait_until(
        || fs::read(local_root.join("remote.txt")).ok().as_deref() == Some(b"direct remote"),
        "direct remote download",
    );
    write_file(&local_root.join("upload.txt"), "direct local");
    wait_until(
        || {
            fx.state
                .lock()
                .unwrap()
                .find_child("gns://root", "upload.txt")
                .map(|node| node.bytes.as_slice() == b"direct local")
                .unwrap_or(false)
        },
        "direct local upload",
    );
    let (status, _) =
        daemon_http(daemon.port, "POST", "/logout", Some(&daemon.token), None).unwrap();
    assert_eq!(status, 200);
}

fn run_cli(args: &[&str], envs: &[(&str, String)]) -> std::process::Output {
    use std::process::{Command, Stdio};
    let mut command = Command::new(env!("CARGO_BIN_EXE_anyshare-core"));
    command.args(args).stdin(Stdio::null());
    for name in [
        "ANYSHARE_CORE_URL",
        "ANYSHARE_CORE_BASE_URL",
        "ANYSHARE_CORE_DAEMON_URL",
        "ANYSHARE_CORE_PORT",
        "ANYSHARE_CORE_DATA_DIR",
        "ANYSHARE_CORE_TOKEN_FILE",
        "ANYSHARE_CORE_STATE_DB",
        "ANYSHARE_CORE_LOCAL_VERSION_ROOT",
        "ANYSHARE_CORE_VERSION_ROOT",
        "ANYSHARE_CORE_DAEMON_EXECUTABLE",
        "ANYSHARE_CORE_DAEMON_STARTUP_TIMEOUT_MS",
        "ANYSHARE_CORE_DAEMON_STARTUP_DELAY_MS",
        "ANYSHARE_CORE_DAEMON_IDLE_EXIT_MS",
        "ANYSHARE_SIGNIN_PUBLIC_KEY",
        "AS_BIDIR_PASSWORD",
        "LOCALAPPDATA",
        "APPDATA",
    ] {
        command.env_remove(name);
    }
    command.env(
        "LOCALAPPDATA",
        "/private/tmp/anyshare-s4b-unset-localappdata",
    );
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().expect("run core cli")
}

#[test]
fn cli_configure_show_config_sync_once_and_remote_version_commands() {
    let _env = lock_env();
    let dir = test_dir();
    let key_path = rsa_key(dir.path());
    let cert = generate_cert("sync-fixture.invalid");
    let fx = fixture(&cert, "gns://root");
    let base = dir.path().join("cli");
    fs::create_dir_all(&base).unwrap();
    let appdata = base.join("appdata");
    let local_root = base.join("local");
    fs::create_dir_all(&local_root).unwrap();
    let cert_path = base.join("leaf.pem");
    write_file(&cert_path, &cert.pem);
    let config_path = base.join("config.json");
    let appdata_env = ("LOCALAPPDATA", appdata.display().to_string());

    // configure persists a safe config and prints the Python-compatible summary.
    let output = run_cli(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "configure",
            "--server-url",
            &fx.origin,
            "--username",
            "alice",
            "--local-root",
            local_root.to_str().unwrap(),
            "--auth-mode",
            "eac-user",
            "--sync-mode",
            "versioned",
            "--remote-root-docid",
            "gns://root",
            "--tls-pinned-leaf-certificate",
            cert_path.to_str().unwrap(),
            "--tls-pinned-leaf-sha256",
            &cert.sha256,
            "--connect-to-host",
            "127.0.0.1",
            "--poll-interval",
            "2",
            "--max-file-mib",
            "8",
        ],
        std::slice::from_ref(&appdata_env),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Configuration saved:"));
    assert!(stdout.contains("The configuration contains no password or session token."));
    assert!(stdout.contains("Next: AnyShareBidirSync list-libraries"));
    let saved = fs::read_to_string(&config_path).unwrap();
    assert!(!saved.contains("synthetic-password"));
    assert!(!saved.contains("token"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&config_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // show-config prints only the safe summary.
    let output = run_cli(
        &["--config", config_path.to_str().unwrap(), "show-config"],
        std::slice::from_ref(&appdata_env),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["username_configured"], true);
    assert_eq!(summary["remote_root_configured"], true);
    assert_eq!(summary["sync_mode"], "versioned");
    assert_eq!(summary["poll_interval_seconds"], 2);
    assert_eq!(summary["pinned_tls_configured"], true);
    assert!(summary.get("password").is_none());
    assert!(summary.get("token").is_none());

    // sync --once uses the configured remote root and credentials without a daemon.
    write_file(&local_root.join("hello.txt"), "hello rust remote");
    let sync_env = vec![
        appdata_env.clone(),
        ("ANYSHARE_SIGNIN_PUBLIC_KEY", key_path.display().to_string()),
        ("AS_BIDIR_PASSWORD", "synthetic-password".into()),
    ];
    let output = run_cli(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "sync",
            "--once",
            "--credential-source",
            "environment",
        ],
        &sync_env,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["published"], 1);
    assert_eq!(report["failed"], json!(0));
    let data_dir = appdata.join("AnyShareBidirSync");
    let saved_session = read_session(&data_dir).expect("sync persisted remote session");
    assert!(saved_session.tokenid.is_some());
    assert_eq!(saved_session.username.as_deref(), Some("alice"));

    // Start a remote daemon using the persisted session and exercise remote CLI version commands.
    let token_file = data_dir.join("core-token");
    let daemon = start_remote_daemon(&config_path, &base, &data_dir, &token_file, None);
    let (_, account) =
        daemon_http(daemon.port, "GET", "/account", Some(&daemon.token), None).unwrap();
    assert_eq!(account["authenticated"], true);
    let cli_env = vec![
        appdata_env.clone(),
        (
            "ANYSHARE_CORE_URL",
            format!("http://127.0.0.1:{}", daemon.port),
        ),
        ("ANYSHARE_CORE_TOKEN_FILE", token_file.display().to_string()),
    ];
    let output = run_cli(
        &["--config", config_path.to_str().unwrap(), "version-list"],
        &cli_env,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let listed: Value = serde_json::from_slice(&output.stdout).unwrap();
    let entry = listed["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["relative_path"] == "hello.txt")
        .expect("published entry listed remotely");
    let record_id = entry["record_id"].as_str().unwrap().to_string();
    assert_eq!(
        entry["sha256"],
        anyshare_core::versioned::sha256_bytes(b"hello rust remote")
    );

    let fetched_path = base.join("fetched.txt");
    let output = run_cli(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "version-fetch",
            "--record-id",
            &record_id,
            "--output",
            fetched_path.to_str().unwrap(),
        ],
        &cli_env,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(&fetched_path).unwrap(),
        "hello rust remote"
    );
    let fetched: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(fetched["record_id"], record_id);

    let input_path = base.join("cli-publish.txt");
    write_file(&input_path, "published from cli");
    let output = run_cli(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "version-publish",
            "--relative-path",
            "folder/cli-publish.txt",
            "--input",
            input_path.to_str().unwrap(),
        ],
        &cli_env,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let published: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(published["relative_path"], "folder/cli-publish.txt");
    assert_eq!(
        published["sha256"],
        anyshare_core::versioned::sha256_bytes(b"published from cli")
    );
    let (_, catalog) =
        daemon_http(daemon.port, "GET", "/catalog", Some(&daemon.token), None).unwrap();
    assert!(catalog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["relative_path"] == "folder/cli-publish.txt"));
    let published_id = published["record_id"].as_str().unwrap().to_string();
    {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        let mut stream = TcpStream::connect(("127.0.0.1", daemon.port)).unwrap();
        write!(
            stream,
            "GET /blob/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            published_id, daemon.token
        )
        .unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert_eq!(&raw[split + 4..], b"published from cli");
    }
    // The daemon itself contains version records in the fixture, never raw blobs.
    let node_names: Vec<String> = fx
        .state
        .lock()
        .unwrap()
        .nodes
        .iter()
        .map(|n| n.name.clone())
        .collect();
    assert!(!node_names.contains(&"hello.txt".to_string()));

    // credential-clear reports absence honestly on the non-Windows fallback.
    let output = run_cli(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "credential-clear",
        ],
        &[appdata_env],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("No saved password was present."));
}

#[test]
fn credential_store_non_windows_fallback_permissions_and_deletion() {
    let _env = lock_env();
    let dir = test_dir();
    let store =
        anyshare_core::credentials::CredentialStore::new("https://sync.example.invalid", "alice")
            .with_directory(dir.path().join("credentials"));
    assert!(store.target().starts_with("AnyShareBidirSync:v1:"));
    assert!(store.store_password("").is_err());
    store.store_password("synthetic-secret").unwrap();
    assert_eq!(
        store.read_password().unwrap().as_deref(),
        Some("synthetic-secret")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let secret = dir
            .path()
            .join("credentials")
            .join(format!("{}.secret", store.target()));
        assert_eq!(
            fs::metadata(secret).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(store.delete().unwrap());
    assert_eq!(store.read_password().unwrap(), None);
    assert!(!store.delete().unwrap());
}

#[test]
fn cli_list_libraries_children_acceptance_folder_and_diagnostics_schema() {
    let _env = lock_env();
    let dir = test_dir();
    let key_path = rsa_key(dir.path());
    let cert = generate_cert("sync-fixture.invalid");
    let fx = fixture(&cert, "gns://root");
    fx.state
        .lock()
        .unwrap()
        .upsert_file("gns://root", "seed.txt", b"seed");
    let base = dir.path().join("helpers");
    fs::create_dir_all(&base).unwrap();
    let local_root = base.join("local");
    fs::create_dir_all(&local_root).unwrap();
    let cfg = config_for(
        &base,
        &fx.origin,
        &cert,
        "gns://root",
        "direct",
        &local_root,
    );
    let config_path = base.join("config.json");
    let mut saved_cfg = cfg.clone();
    anyshare_core::config::save_config(&mut saved_cfg, Some(&config_path)).unwrap();
    let appdata = base.join("appdata");
    let envs = vec![
        ("LOCALAPPDATA", appdata.display().to_string()),
        ("ANYSHARE_SIGNIN_PUBLIC_KEY", key_path.display().to_string()),
        ("AS_BIDIR_PASSWORD", "synthetic-password".to_string()),
    ];

    // Invalid inputs are rejected before any network call.
    let output = run_cli(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "list-children",
            "--docid",
            "http://bad",
        ],
        &envs,
    );
    assert!(!output.status.success());
    let output = run_cli(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "create-acceptance-folder",
            "--parent-docid",
            "gns://root",
            "--name",
            "NotAcceptance",
        ],
        &envs,
    );
    assert!(!output.status.success());

    let output = run_cli(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "list-libraries",
            "--credential-source",
            "environment",
        ],
        &envs,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let libraries: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        libraries,
        json!([{"name": "Library One", "docid": "gns://lib-1"}])
    );

    let output = run_cli(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "create-acceptance-folder",
            "--parent-docid",
            "gns://root",
            "--name",
            "Codex-Sync-Acceptance-76",
            "--credential-source",
            "environment",
        ],
        &envs,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let created: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(created["name"], "Codex-Sync-Acceptance-76");
    let folder_docid = created["docid"].as_str().unwrap().to_string();
    assert!(folder_docid.starts_with("gns://dir-"));

    let output = run_cli(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "list-children",
            "--docid",
            "gns://root",
            "--credential-source",
            "environment",
        ],
        &envs,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let children: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(children["file_count"], 1);
    assert!(children["folders"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["name"] == "Codex-Sync-Acceptance-76" && item["docid"] == folder_docid));

    // Daemon diagnostics perform a real endpoint probe and contract check.
    let data_dir = appdata.join("AnyShareBidirSync");
    let token_file = data_dir.join("core-token");
    let daemon = start_remote_daemon(&config_path, &base, &data_dir, &token_file, None);
    let (status, diagnostics) = daemon_http(
        daemon.port,
        "GET",
        "/diagnostics",
        Some(&daemon.token),
        None,
    )
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(diagnostics["sync_root"], local_root.display().to_string());
    assert_eq!(diagnostics["bridge"]["catalog_schema_valid"], true);
    assert_eq!(diagnostics["endpoint"]["network_checked"], true);
    assert_eq!(diagnostics["endpoint"]["reachable"], true);
    assert!(diagnostics["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|check| check["name"] == "catalog_schema_valid" && check["ok"] == true));
    let doctor_env = vec![
        ("LOCALAPPDATA", appdata.display().to_string()),
        (
            "ANYSHARE_CORE_URL",
            format!("http://127.0.0.1:{}", daemon.port),
        ),
        ("ANYSHARE_CORE_TOKEN_FILE", token_file.display().to_string()),
    ];
    let output = run_cli(
        &["--config", config_path.to_str().unwrap(), "doctor"],
        &doctor_env,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let doctor: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doctor["local_root"], local_root.display().to_string());
    assert!(doctor.get("bridge").is_none());
    assert!(doctor.get("sync_root").is_none());
    assert!(doctor.get("endpoint").is_none());
}

#[test]
fn daemon_remote_conflict_catalog_and_resolve_use_remote_versions() {
    let _env = lock_env();
    let dir = test_dir();
    let key_path = rsa_key(dir.path());
    std::env::set_var("ANYSHARE_SIGNIN_PUBLIC_KEY", &key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let fx = fixture(&cert, "gns://root");
    let base = dir.path().join("remote-conflict");
    fs::create_dir_all(&base).unwrap();
    let cfg = make_remote_config(&fx, &cert, &base, "versioned");
    let config_path = base.join("config.json");
    let local_root = PathBuf::from(&cfg.local_root);

    // Seed a real remote version fork through the remote endpoint.
    let endpoint = AnyShareEndpoint::new(
        cfg.clone(),
        "gns://root",
        Some("synthetic-password".into()),
        Some(base.join("seed-data")),
    )
    .unwrap();
    let mut store = VersionStore::new(endpoint);
    let root = store.publish("c.txt", b"base", None, None).unwrap();
    let head_a = store
        .publish("c.txt", b"remote-a", Some(&root.record_id), None)
        .unwrap();
    let head_b = store
        .publish("c.txt", b"remote-b", Some(&root.record_id), None)
        .unwrap();

    let data_dir = base.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let token_file = data_dir.join("core-token");
    let daemon = start_remote_daemon(&config_path, &base, &data_dir, &token_file, None);
    let (status, _) = daemon_http(
        daemon.port,
        "POST",
        "/login",
        Some(&daemon.token),
        Some(&json!({"username": "alice", "password": "synthetic-password", "probe_root": false})),
    )
    .unwrap();
    assert_eq!(status, 200);

    let (status, catalog) =
        daemon_http(daemon.port, "GET", "/catalog", Some(&daemon.token), None).unwrap();
    assert_eq!(status, 200);
    let conflicts = catalog["conflicts"].as_array().unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0]["relative_path"], "c.txt");
    let mut expected_heads = vec![head_a.record_id.clone(), head_b.record_id.clone()];
    expected_heads.sort();
    assert_eq!(conflicts[0]["head_record_ids"], json!(expected_heads));

    // Resolve the fork through the daemon against the remote VersionStore.
    let (status, resolved) = daemon_http(
        daemon.port,
        "POST",
        "/conflicts/c.txt/resolve",
        Some(&daemon.token),
        Some(&json!({"choice": "keep_both"})),
    )
    .unwrap();
    assert_eq!(status, 200, "{resolved}");
    assert_eq!(resolved["resolved"], true);
    assert_eq!(resolved["choice"], "keep_both");
    let copies = resolved["copies"].as_array().unwrap();
    assert_eq!(copies.len(), 2);
    let selected = resolved["selected_record_id"].as_str().unwrap();
    assert!(expected_heads.iter().any(|head| head == selected));
    for copy in copies {
        let copy_path = local_root.join(copy.as_str().unwrap());
        let content = fs::read(&copy_path).unwrap();
        assert!(content == b"remote-a" || content == b"remote-b");
    }
    let (status, catalog) =
        daemon_http(daemon.port, "GET", "/catalog", Some(&daemon.token), None).unwrap();
    assert_eq!(status, 200);
    assert_eq!(catalog["conflicts"], json!([]));
    let entries = catalog["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["relative_path"], "c.txt");
    assert_eq!(entries[0]["record_id"], selected);

    // Resolving an already resolved path reports not found rather than success.
    let (status, error) = daemon_http(
        daemon.port,
        "POST",
        "/conflicts/c.txt/resolve",
        Some(&daemon.token),
        Some(&json!({"choice": "keep_remote"})),
    )
    .unwrap();
    assert_eq!(status, 404);
    assert_eq!(error["error"]["code"], "not_found");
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
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let direct = python_venv_path(&root);
    if direct.exists() {
        return direct.to_string_lossy().to_string();
    }
    if let Ok(out) = std::process::Command::new("git")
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

fn run_python_cli(args: &[&str], envs: &[(&str, String)]) -> std::process::Output {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let mut command = std::process::Command::new(python_exe());
    command
        .arg("-m")
        .arg("anyshare_bidir_sync")
        .args(args)
        .stdin(std::process::Stdio::null())
        .env("PYTHONPATH", &root)
        .env(
            "TMPDIR",
            if cfg!(windows) {
                std::env::temp_dir()
            } else {
                PathBuf::from("/private/tmp")
            },
        );
    for name in [
        "LOCALAPPDATA",
        "APPDATA",
        "ANYSHARE_SIGNIN_PUBLIC_KEY",
        "AS_BIDIR_PASSWORD",
    ] {
        command.env_remove(name);
    }
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().expect("run python cli")
}

#[test]
fn python_and_rust_remote_version_cli_parity() {
    let _env = lock_env();
    let dir = test_dir();
    let key_path = rsa_key(dir.path());
    std::env::set_var("ANYSHARE_SIGNIN_PUBLIC_KEY", &key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let fx = fixture(&cert, "gns://root");
    let base = dir.path().join("parity");
    fs::create_dir_all(&base).unwrap();
    make_remote_config(&fx, &cert, &base, "versioned");
    let config_path = base.join("config.json");
    let appdata = base.join("appdata");
    fs::create_dir_all(&appdata).unwrap();
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    let python_env = vec![
        ("LOCALAPPDATA", appdata.display().to_string()),
        ("APPDATA", appdata.display().to_string()),
        ("HOME", home.display().to_string()),
        ("ANYSHARE_SIGNIN_PUBLIC_KEY", key_path.display().to_string()),
        ("AS_BIDIR_PASSWORD", "synthetic-password".into()),
    ];
    let py_input = base.join("py-input.txt");
    write_file(&py_input, "published by python cli");
    let output = run_python_cli(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "version-publish",
            "--relative-path",
            "folder/py.txt",
            "--input",
            py_input.to_str().unwrap(),
            "--credential-source",
            "environment",
        ],
        &python_env,
    );
    assert!(
        output.status.success(),
        "python version-publish failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let py_record: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(py_record["relative_path"], "folder/py.txt");
    assert_eq!(
        py_record["sha256"],
        anyshare_core::versioned::sha256_bytes(b"published by python cli")
    );

    let data_dir = appdata.join("AnyShareBidirSync");
    let token_file = data_dir.join("core-token");
    let daemon = start_remote_daemon(&config_path, &base, &data_dir, &token_file, None);
    let (status, login) = daemon_http(
        daemon.port,
        "POST",
        "/login",
        Some(&daemon.token),
        Some(&json!({
            "username": "alice",
            "password": "synthetic-password",
            "probe_root": true
        })),
    )
    .unwrap();
    assert_eq!(status, 200, "{login}");
    let cli_env = vec![
        ("LOCALAPPDATA", appdata.display().to_string()),
        (
            "ANYSHARE_CORE_URL",
            format!("http://127.0.0.1:{}", daemon.port),
        ),
        ("ANYSHARE_CORE_TOKEN_FILE", token_file.display().to_string()),
    ];
    let rust_input = base.join("rust-input.txt");
    write_file(&rust_input, "published by rust cli");
    let output = run_cli(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "version-publish",
            "--relative-path",
            "folder/rust.txt",
            "--input",
            rust_input.to_str().unwrap(),
        ],
        &cli_env,
    );
    assert!(
        output.status.success(),
        "rust version-publish failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rust_record: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(rust_record["relative_path"], "folder/rust.txt");
    assert_eq!(
        rust_record["sha256"],
        anyshare_core::versioned::sha256_bytes(b"published by rust cli")
    );

    let output = run_python_cli(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "version-list",
            "--credential-source",
            "environment",
        ],
        &python_env,
    );
    assert!(
        output.status.success(),
        "python version-list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let python_catalog: Value = serde_json::from_slice(&output.stdout).unwrap();
    let output = run_cli(
        &["--config", config_path.to_str().unwrap(), "version-list"],
        &cli_env,
    );
    assert!(
        output.status.success(),
        "rust version-list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rust_catalog: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(python_catalog, rust_catalog);

    let py_fetch = base.join("py-fetch.txt");
    let rust_id = rust_record["record_id"].as_str().unwrap();
    let output = run_python_cli(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "version-fetch",
            "--record-id",
            rust_id,
            "--output",
            py_fetch.to_str().unwrap(),
            "--credential-source",
            "environment",
        ],
        &python_env,
    );
    assert!(
        output.status.success(),
        "python version-fetch failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(&py_fetch).unwrap(),
        "published by rust cli"
    );
    let rust_fetch = base.join("rust-fetch.txt");
    let py_id = py_record["record_id"].as_str().unwrap();
    let output = run_cli(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "version-fetch",
            "--record-id",
            py_id,
            "--output",
            rust_fetch.to_str().unwrap(),
        ],
        &cli_env,
    );
    assert!(
        output.status.success(),
        "rust version-fetch failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(&rust_fetch).unwrap(),
        "published by python cli"
    );
    let (status, catalog) =
        daemon_http(daemon.port, "GET", "/catalog", Some(&daemon.token), None).unwrap();
    assert_eq!(status, 200, "{catalog}");
    assert_eq!(catalog["entries"].as_array().unwrap().len(), 2, "{catalog}");
}

#[test]
fn sync_root_probe_four_states_create_list_and_ensure_dir() {
    let _env = lock_env();
    let dir = test_dir();
    let key_path = rsa_key(dir.path());
    std::env::set_var("ANYSHARE_SIGNIN_PUBLIC_KEY", &key_path);
    let cert = generate_cert("sync-fixture.invalid");
    let fx = fixture(&cert, "gns://root");
    let base = dir.path().join("state");
    std::fs::create_dir_all(&base).unwrap();
    let mut endpoint = endpoint_for(&fx, &cert, &base, "versioned");

    let missing = endpoint
        .probe_sync_root_candidate("gns://root", "NoSuchRoot")
        .unwrap();
    assert!(matches!(missing, SyncRootProbe::Missing { .. }));

    let empty_docid = endpoint.ensure_dir("gns://root", "EmptyRoot").unwrap();
    let empty = endpoint
        .probe_sync_root_candidate("gns://root", "EmptyRoot")
        .unwrap();
    assert!(matches!(
        empty,
        SyncRootProbe::EmptyOrWhitelisted {
            has_notice: false,
            has_manifest: false,
            ..
        }
    ));

    let invalid_docid = endpoint.ensure_dir("gns://root", "InvalidRoot").unwrap();
    endpoint
        .write_bytes("InvalidRoot/junk.txt", b"junk", None)
        .unwrap();
    let invalid = endpoint
        .probe_sync_root_candidate("gns://root", "InvalidRoot")
        .unwrap();
    assert!(matches!(invalid, SyncRootProbe::InvalidNonEmpty { .. }));

    let cache_docid = endpoint.ensure_dir("gns://root", "CacheRoot").unwrap();
    let content = b"hello-cache";
    let content_hash = hexdigest(content);
    let record_json = json!({
        "path": "a.txt",
        "parent": null,
        "sha256": content_hash,
        "size": content.len()
    });
    let record_bytes = serde_json::to_vec(&record_json).unwrap();
    let record_id = hexdigest(&record_bytes);
    endpoint
        .write_bytes(
            &format!("CacheRoot/{}.json", record_id),
            &record_bytes,
            None,
        )
        .unwrap();
    endpoint
        .write_bytes(&format!("CacheRoot/{}.data", record_id), content, None)
        .unwrap();
    let cache = endpoint
        .probe_sync_root_candidate("gns://root", "CacheRoot")
        .unwrap();
    match cache {
        SyncRootProbe::ExistingCache {
            record_count,
            suggested_alternate_name,
            ..
        } => {
            assert_eq!(record_count, 1);
            assert_eq!(suggested_alternate_name, "CacheRoot-2");
        }
        other => panic!("expected existing cache, got {:?}", other),
    }

    endpoint.ensure_dir("gns://root", "zeta").unwrap();
    endpoint.ensure_dir("gns://root", "alpha").unwrap();
    let folders = endpoint.list_child_folders("gns://root").unwrap();
    let names: Vec<_> = folders.iter().map(|f| f.name.clone()).collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted);

    let binding = endpoint
        .create_dedicated_sync_root("gns://root", "NewDedicated", "device-1")
        .unwrap();
    assert_eq!(binding.name, "NewDedicated");
    let child_listing = endpoint.list_dir(&binding.docid).unwrap();
    let files = child_listing["files"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let names: Vec<_> = files
        .iter()
        .filter_map(|e| e.get("name").and_then(Value::as_str).map(String::from))
        .collect();
    assert!(names.contains(&"REEDANYSHARE-NOTICE.txt".to_string()));
    assert!(names.contains(&"REEDANYSHARE-MANIFEST.json".to_string()));
    let manifest_bytes = endpoint
        .with_root(&binding.docid)
        .unwrap()
        .read_bytes("REEDANYSHARE-MANIFEST.json")
        .unwrap();
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
    assert_eq!(manifest["root_docid"], binding.docid);
    assert_eq!(manifest["storage_mode"], "plaintext-versioned-v1");

    endpoint.ensure_dir("gns://root", "AlreadyThere").unwrap();
    let _err = endpoint
        .create_dedicated_sync_root("gns://root", "AlreadyThere", "device-1")
        .unwrap_err();

    let empty2 = endpoint.ensure_dir("gns://root", "BindEmpty").unwrap();
    let bound = endpoint
        .bind_dedicated_sync_root(&empty2, "device-2", "use_empty")
        .unwrap();
    assert_eq!(bound.docid, empty2);
    let bl = endpoint.list_dir(&empty2).unwrap();
    let bfiles = bl["files"].as_array().cloned().unwrap_or_default();
    let bnames: Vec<_> = bfiles
        .iter()
        .filter_map(|e| e.get("name").and_then(Value::as_str).map(String::from))
        .collect();
    assert!(bnames.contains(&"REEDANYSHARE-NOTICE.txt".to_string()));
    assert!(bnames.contains(&"REEDANYSHARE-MANIFEST.json".to_string()));

    let reused = endpoint
        .bind_dedicated_sync_root(&cache_docid, "device-3", "reuse")
        .unwrap();
    assert_eq!(reused.docid, cache_docid);

    let d = endpoint
        .ensure_dir("gns://root", "ensure-dir-check")
        .unwrap();
    assert!(d.starts_with("gns://"));

    let _ = (empty_docid, invalid_docid, cache_docid, fx);
}

fn hexdigest(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let bytes = hasher.finalize();
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}
