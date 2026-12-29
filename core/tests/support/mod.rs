#![allow(dead_code)]

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub struct TestCert {
    pub cert_der: CertificateDer<'static>,
    pub key_der: PrivateKeyDer<'static>,
    pub pem: String,
    pub sha256: String,
}

pub fn generate_cert(san: &str) -> TestCert {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec![san.to_string()]).expect("rcgen");
    let cert_der = cert.der().clone();
    let key_bytes = key_pair.serialize_der();
    let sha256 = hex_lower(&Sha256::digest(cert_der.as_ref()));
    TestCert {
        cert_der,
        key_der: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes)),
        pem: cert.pem(),
        sha256,
    }
}

/// Generate a leaf certificate signed by a separate CA (not self-signed),
/// matching the shape of the real deployment certificate.
pub fn generate_ca_signed_cert(san: &str) -> TestCert {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let leaf_params = rcgen::CertificateParams::new(vec![san.to_string()]).expect("leaf params");
    let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .expect("leaf cert");
    let cert_der = leaf_cert.der().clone();
    let key_bytes = leaf_key.serialize_der();
    let sha256 = hex_lower(&Sha256::digest(cert_der.as_ref()));
    TestCert {
        cert_der,
        key_der: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes)),
        pem: leaf_cert.pem(),
        sha256,
    }
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RecordedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == lower)
            .map(|(_, v)| v.as_str())
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("request body must be JSON")
    }
}

pub struct HttpResponse {
    pub status: u16,
    pub body: String,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
}

impl HttpResponse {
    pub fn json(status: u16, value: &Value) -> Self {
        Self {
            status,
            body: serde_json::to_string(value).unwrap(),
            content_type: "application/json".to_string(),
            headers: Vec::new(),
        }
    }

    pub fn text(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            body: body.into(),
            content_type: "text/plain".to_string(),
            headers: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

pub struct TestServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TestServer {
    pub fn start<F>(cert: &TestCert, handler: F) -> Self
    where
        F: Fn(&RecordedRequest) -> HttpResponse + Send + Sync + 'static,
    {
        // ring provider is used explicitly to mirror the pinned verifier setup;
        // the post-quantum deprecation note does not apply to this fixture.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert_der.clone()], cert.key_der.clone_key())
            .expect("server cert");
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let requests: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let requests_thread = Arc::clone(&requests);
        let shutdown_thread = Arc::clone(&shutdown);
        let handler = Arc::new(handler);
        let handle = thread::spawn(move || {
            while !shutdown_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let conn = match rustls::ServerConnection::new(Arc::clone(&config)) {
                            Ok(c) => c,
                            Err(_) => continue,
                        };
                        let mut tls = rustls::StreamOwned::new(conn, stream);
                        if let Some(request) = read_request(&mut tls) {
                            let response = handler(&request);
                            requests_thread.lock().unwrap().push(request);
                            let reason = match response.status {
                                200 => "OK",
                                401 => "Unauthorized",
                                403 => "Forbidden",
                                404 => "Not Found",
                                500 => "Internal Server Error",
                                _ => "Status",
                            };
                            let mut head = format!(
                                "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                                response.status,
                                reason,
                                response.content_type,
                                response.body.len()
                            );
                            for (k, v) in &response.headers {
                                head.push_str(&format!("{}: {}\r\n", k, v));
                            }
                            head.push_str("\r\n");
                            let _ = tls.write_all(head.as_bytes());
                            let _ = tls.write_all(response.body.as_bytes());
                            let _ = tls.flush();
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Self {
            addr,
            requests,
            shutdown,
            handle: Some(handle),
        }
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn origin(&self, host: &str) -> String {
        format!("https://{}:{}", host, self.port())
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn read_request(
    tls: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
) -> Option<RecordedRequest> {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        match tls.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    let content_length: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let body_start = header_end + 4;
    while buf.len() < body_start + content_length {
        match tls.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    let body = buf[body_start..std::cmp::min(buf.len(), body_start + content_length)].to_vec();
    Some(RecordedRequest {
        method,
        target,
        headers,
        body,
    })
}

pub struct SequenceServer {
    pub server: TestServer,
    pub responses: Arc<Mutex<VecDeque<HttpResponse>>>,
}

impl SequenceServer {
    pub fn start(cert: &TestCert, responses: Vec<HttpResponse>) -> Self {
        let queue: Arc<Mutex<VecDeque<HttpResponse>>> = Arc::new(Mutex::new(responses.into()));
        let queue_thread = Arc::clone(&queue);
        let server = TestServer::start(cert, move |_req| {
            queue_thread.lock().unwrap().pop_front().unwrap_or_else(|| {
                HttpResponse::json(500, &serde_json::json!({"error": "unexpected request"}))
            })
        });
        Self {
            server,
            responses: queue,
        }
    }
}

pub fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
}

/// Build a config JSON value accepted by `load_config`.
pub fn config_json(dir: &Path, server_url: &str, remote_root: Option<&str>, extra: Value) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("server_url".into(), Value::String(server_url.to_string()));
    obj.insert(
        "username".into(),
        Value::String("synthetic-user".to_string()),
    );
    obj.insert(
        "local_root".into(),
        Value::String(dir.join("sync-root").display().to_string()),
    );
    if let Some(root) = remote_root {
        obj.insert("remote_root_docid".into(), Value::String(root.to_string()));
    }
    if let Value::Object(extra) = extra {
        for (k, v) in extra {
            obj.insert(k, v);
        }
    }
    Value::Object(obj)
}

pub fn write_config(dir: &Path, value: &Value) -> PathBuf {
    let path = dir.join("config.json");
    write_file(&path, &serde_json::to_string_pretty(value).unwrap());
    path
}

pub fn pinned_extra(cert_path: &Path, sha256: &str) -> Value {
    serde_json::json!({
        "tls_pinned_leaf_certificate": cert_path.display().to_string(),
        "tls_pinned_leaf_sha256": sha256,
        "connect_to_host": "127.0.0.1",
    })
}
