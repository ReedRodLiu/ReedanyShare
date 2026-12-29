//! Test-only loopback HTTP server used by client, engine, and stream tests.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct MockRequest {
    pub method: String,
    /// Path including query string.
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: String,
}

impl MockRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or(serde_json::Value::Null)
    }
}

type Handler = Arc<dyn Fn(&MockRequest, &mut TcpStream) + Send + Sync + 'static>;

pub struct MockServer {
    pub addr: SocketAddr,
    pub base_url: String,
    requests: Arc<Mutex<Vec<MockRequest>>>,
    shutdown: Arc<AtomicBool>,
}

impl MockServer {
    pub fn start<F>(handler: F) -> Self
    where
        F: Fn(&MockRequest, &mut TcpStream) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let addr = listener.local_addr().expect("local addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        let shutdown = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&shutdown);
        let handler: Handler = Arc::new(handler);
        thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let handler = Arc::clone(&handler);
                        let seen = Arc::clone(&seen);
                        thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                            if let Some(request) = read_request(&stream) {
                                seen.lock().unwrap().push(request.clone());
                                let mut stream = stream;
                                handler(&request, &mut stream);
                            }
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            base_url: format!("http://{addr}"),
            addr,
            requests,
            shutdown,
        }
    }

    pub fn requests(&self) -> Vec<MockRequest> {
        self.requests.lock().unwrap().clone()
    }

    pub fn take_requests(&self) -> Vec<MockRequest> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

fn read_request(stream: &TcpStream) -> Option<MockRequest> {
    let mut reader = stream.try_clone().ok()?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let n = reader.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subslice(&buffer, b"\r\n\r\n") {
            break pos;
        }
        if buffer.len() > 128 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let content_length = headers
        .get("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buffer[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = reader.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Some(MockRequest {
        method,
        path,
        headers,
        body: String::from_utf8_lossy(&body).to_string(),
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub fn write_json(stream: &mut TcpStream, status: u16, reason: &str, body: &serde_json::Value) {
    let body = serde_json::to_string(body).unwrap_or_else(|_| "{}".into());
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Contract-Version: 1.0\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

pub fn write_error(stream: &mut TcpStream, status: u16, code: &str, message: &str) {
    write_json(
        stream,
        status,
        "Error",
        &serde_json::json!({"error": {"code": code, "message": message, "retryable": false}}),
    );
}

pub fn write_sse_head(stream: &mut TcpStream, status: u16) {
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nX-Contract-Version: 1.0\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.flush();
}

pub fn write_sse_event(
    stream: &mut TcpStream,
    id: u64,
    event_type: &str,
    data: &serde_json::Value,
) {
    // Mirrors the daemon's `event_wire_json`: the nested `data` envelope
    // member carries id/type/timestamp + payload fields, and the payload fields
    // are flattened next to the envelope members.
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let extra = data.as_object().cloned().unwrap_or_default();
    let mut nested = extra.clone();
    nested.insert("id".into(), serde_json::json!(id));
    nested.insert("type".into(), serde_json::json!(event_type));
    nested.insert("timestamp".into(), serde_json::json!(timestamp));
    let mut wire = serde_json::Map::new();
    wire.insert("id".into(), serde_json::json!(id));
    wire.insert("type".into(), serde_json::json!(event_type));
    wire.insert("timestamp".into(), serde_json::json!(timestamp));
    wire.insert("data".into(), serde_json::Value::Object(nested));
    for (key, value) in extra {
        if !matches!(key.as_str(), "id" | "type" | "timestamp" | "data") {
            wire.insert(key, value);
        }
    }
    let payload = serde_json::Value::Object(wire);
    let frame = format!("id: {id}\nevent: {event_type}\ndata: {payload}\n\n");
    let _ = stream.write_all(frame.as_bytes());
    let _ = stream.flush();
}
