// `HttpError` intentionally carries optional TLS certificate payloads, so its
// `Result` is larger than clippy's default threshold; the size is not actionable.
#![allow(clippy::result_large_err)]
//! Synchronous HTTPS transport backed by OpenSSL.
//!
//! The deployment AnyShare endpoints used by this project accept only TLS 1.2
//! with CBC cipher suites. rustls and SecureTransport cannot negotiate those
//! servers, so the remote transport uses OpenSSL while keeping the project's
//! TLS policy: certificate and hostname verification are always enabled,
//! optional leaf-certificate SHA-256 pinning requires a mapped connect target,
//! redirects are never followed, environment proxies are ignored, and the
//! HTTP `Host` header keeps the origin hostname.

use crate::config::UserConfig;
use crate::error::CoreError;
use crate::tls;
pub use crate::tls::{TlsPinChangedError, TlsProbeResult};
use openssl::ssl::{
    HandshakeError, Ssl, SslContext, SslContextBuilder, SslMethod, SslOptions, SslVerifyMode,
};
use openssl::x509::verify::{X509CheckFlags, X509VerifyFlags};
use openssl::x509::X509;
use sha2::{Digest, Sha256};
use std::io::{BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use url::{Host, Url};

const MAX_HEADER_BYTES: usize = 128 * 1024;
const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_RESPONSE_BYTES: usize = 512 * 1024 * 1024;

#[derive(Clone)]
pub struct HttpClient {
    inner: Arc<HttpClientInner>,
}

impl std::fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpClient").finish()
    }
}

struct HttpClientInner {
    ssl: Option<Arc<SslContext>>,
    /// Canonical server origin host entered by the user (used to select connect_to_host).
    origin_host: Option<String>,
    /// Certificate SAN origin used only for HTTP Host header and TLS verification behind NAT.
    host_override: Option<String>,
    connect_to_host: Option<String>,
    default_timeout: Duration,
    tls_pinned_sha256: Option<String>,
}

#[derive(Clone, Debug)]
pub struct HttpError {
    timeout: bool,
    connect: bool,
    message: String,
    pub tls_pin_changed: Option<crate::tls::TlsPinChangedError>,
}

impl HttpError {
    fn new(timeout: bool, connect: bool, message: impl Into<String>) -> Self {
        Self {
            timeout,
            connect,
            message: message.into(),
            tls_pin_changed: None,
        }
    }

    fn connect(message: impl Into<String>) -> Self {
        Self::new(false, true, message)
    }

    fn request(message: impl Into<String>) -> Self {
        Self::new(false, false, message)
    }

    fn io(error: std::io::Error, connect: bool) -> Self {
        let timeout = matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        );
        Self::new(timeout, connect, error.to_string())
    }

    pub fn is_timeout(&self) -> bool {
        self.timeout
    }

    pub fn is_connect(&self) -> bool {
        self.connect
    }

    pub fn tls_pin_changed(&self) -> Option<&crate::tls::TlsPinChangedError> {
        self.tls_pin_changed.as_ref()
    }

    pub fn is_tls_pin_changed(&self) -> bool {
        self.tls_pin_changed.is_some()
    }
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HttpError {}

pub fn exception_name(error: &HttpError) -> &'static str {
    if error.is_tls_pin_changed() {
        "TlsPinChangedError"
    } else if error.is_timeout() && error.is_connect() {
        "ConnectTimeout"
    } else if error.is_timeout() {
        "Timeout"
    } else if error.is_connect() {
        "ConnectionError"
    } else {
        "RequestException"
    }
}

pub fn exception_chain(error: &HttpError) -> &'static str {
    if error.is_timeout() && error.is_connect() {
        "ConnectionError>TimeoutError"
    } else if error.is_timeout() {
        "TimeoutError"
    } else if error.is_connect() {
        "ConnectionError"
    } else {
        "RequestException"
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusCode(u16);

impl StatusCode {
    pub fn as_u16(self) -> u16 {
        self.0
    }

    pub fn is_success(self) -> bool {
        (200..300).contains(&self.0)
    }
}

#[derive(Debug)]
pub struct Response {
    status: StatusCode,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    pub fn status(&self) -> StatusCode {
        self.status
    }

    #[allow(dead_code)]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    pub fn bytes(self) -> Result<Vec<u8>, HttpError> {
        Ok(self.body)
    }

    pub fn text(self) -> Result<String, HttpError> {
        String::from_utf8(self.body)
            .map_err(|e| HttpError::request(format!("response body was not valid UTF-8: {e}")))
    }
}

pub struct RequestBuilder<'a> {
    client: &'a HttpClient,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    timeout: Option<Duration>,
}

impl RequestBuilder<'_> {
    pub fn header<K: AsRef<str>, V: AsRef<str>>(mut self, name: K, value: V) -> Self {
        self.headers
            .push((name.as_ref().to_string(), value.as_ref().to_string()));
        self
    }

    pub fn body<B: Into<Vec<u8>>>(mut self, body: B) -> Self {
        self.body = Some(body.into());
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn send(self) -> Result<Response, HttpError> {
        self.client.send(self)
    }
}

impl HttpClient {
    pub fn get(&self, url: &str) -> RequestBuilder<'_> {
        self.request("GET", url)
    }

    pub fn post(&self, url: &str) -> RequestBuilder<'_> {
        self.request("POST", url)
    }

    pub fn request(&self, method: &str, url: &str) -> RequestBuilder<'_> {
        RequestBuilder {
            client: self,
            method: method.to_string(),
            url: url.to_string(),
            headers: Vec::new(),
            body: None,
            timeout: None,
        }
    }

    fn send(&self, request: RequestBuilder<'_>) -> Result<Response, HttpError> {
        let RequestBuilder {
            method: raw_method,
            url: raw_url,
            headers,
            body,
            timeout,
            ..
        } = request;
        let url = Url::parse(&raw_url)
            .map_err(|e| HttpError::request(format!("invalid request URL: {e}")))?;
        if url.scheme() != "https" && url.scheme() != "http" {
            return Err(HttpError::request(format!(
                "unsupported URL scheme: {}",
                url.scheme()
            )));
        }
        let method = raw_method.to_ascii_uppercase();
        if !is_token(&method) {
            return Err(HttpError::request("invalid HTTP method"));
        }
        let host = url
            .host()
            .ok_or_else(|| HttpError::request("request URL has no host"))?;
        let host_plain = match &host {
            Host::Domain(domain) => domain.to_string(),
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => ip.to_string(),
        };
        let default_port = if url.scheme() == "https" { 443 } else { 80 };
        let port = url.port().unwrap_or(default_port);
        let effective_host = self.inner.host_override.as_deref().unwrap_or(&host_plain);
        let host_header = if effective_host.contains(':') && !effective_host.starts_with('[') {
            if port == default_port {
                format!("[{effective_host}]")
            } else {
                format!("[{effective_host}]:{port}")
            }
        } else if port == default_port {
            effective_host.to_string()
        } else {
            format!("{effective_host}:{port}")
        };
        let target = build_target(&url);
        let request_bytes =
            encode_request(&method, &target, &host_header, &headers, body.as_deref())?;

        let connect_host = if self
            .inner
            .origin_host
            .as_deref()
            .map(|origin| origin.eq_ignore_ascii_case(&host_plain))
            .unwrap_or(false)
        {
            self.inner
                .connect_to_host
                .clone()
                .unwrap_or_else(|| host_plain.clone())
        } else {
            host_plain.clone()
        };
        let timeout = timeout.unwrap_or(self.inner.default_timeout);
        let stream = connect_tcp(&connect_host, port, timeout)?;
        let _ = stream.set_nodelay(true);
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| HttpError::io(e, false))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| HttpError::io(e, false))?;

        if url.scheme() == "https" {
            let ctx = self
                .inner
                .ssl
                .as_ref()
                .ok_or_else(|| HttpError::connect("HTTPS client has no TLS context"))?;
            let mut ssl =
                Ssl::new(ctx).map_err(|e| HttpError::connect(format!("TLS setup failed: {e}")))?;
            if matches!(host, Host::Domain(_)) {
                ssl.set_hostname(effective_host)
                    .map_err(|e| HttpError::connect(format!("TLS SNI setup failed: {e}")))?;
            }
            let stream = match ssl.connect(stream) {
                Ok(stream) => stream,
                Err(HandshakeError::SetupFailure(error)) => {
                    return Err(HttpError::connect(format!("TLS setup failed: {error}")));
                }
                Err(HandshakeError::Failure(mid)) => {
                    if let Some(expected) = self.inner.tls_pinned_sha256.clone() {
                        if let Ok(cert) = openssl_metadata_certificate(
                            &connect_host,
                            port,
                            timeout,
                            effective_host,
                        ) {
                            if let Ok((observed, san_entries, leaf_pem)) =
                                extract_certificate(&cert)
                            {
                                if observed != expected {
                                    let mut err = HttpError::connect(format!(
                                        "TLS handshake failed: {}",
                                        mid.error()
                                    ));
                                    err.tls_pin_changed = Some(crate::tls::TlsPinChangedError {
                                        expected_sha256: expected,
                                        observed_sha256: observed,
                                        san_entries,
                                        leaf_pem,
                                    });
                                    return Err(err);
                                }
                            }
                        }
                    }
                    return Err(HttpError::connect(format!(
                        "TLS handshake failed: {}",
                        mid.error()
                    )));
                }
                Err(HandshakeError::WouldBlock(_)) => {
                    return Err(HttpError::connect("TLS handshake would block"));
                }
            };
            exchange(stream, &request_bytes, &method)
        } else {
            exchange(stream, &request_bytes, &method)
        }
    }
}

fn exchange<S: Read + Write>(
    mut stream: S,
    request: &[u8],
    method: &str,
) -> Result<Response, HttpError> {
    stream
        .write_all(request)
        .map_err(|e| HttpError::io(e, false))?;
    stream.flush().map_err(|e| HttpError::io(e, false))?;
    let mut reader = BufReader::new(stream);
    let status_line = read_http_line(&mut reader).map_err(|e| HttpError::io(e, false))?;
    let status = parse_status_line(&status_line)?;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut header_bytes = status_line.len() + 2;
    loop {
        let line = read_http_line(&mut reader).map_err(|e| HttpError::io(e, false))?;
        header_bytes += line.len() + 2;
        if header_bytes > MAX_HEADER_BYTES {
            return Err(HttpError::request("HTTP response headers are too large"));
        }
        if line.is_empty() {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| HttpError::request("malformed HTTP response header"))?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    let header = |name: &str| -> Option<&str> {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    };
    let chunked = header("transfer-encoding")
        .map(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        })
        .unwrap_or(false);
    let content_length = header("content-length")
        .map(|value| {
            value
                .trim()
                .parse::<usize>()
                .map_err(|_| HttpError::request("invalid HTTP Content-Length"))
        })
        .transpose()?;
    let no_body = method == "HEAD" || status.0 == 204 || status.0 == 304;
    let body = if no_body {
        Vec::new()
    } else if chunked {
        read_chunked(&mut reader)?
    } else if let Some(length) = content_length {
        if length > MAX_RESPONSE_BYTES {
            return Err(HttpError::request("HTTP response body is too large"));
        }
        let mut body = vec![0u8; length];
        reader
            .read_exact(&mut body)
            .map_err(|e| HttpError::io(e, false))?;
        body
    } else {
        let mut body = Vec::new();
        let mut limited = reader.take((MAX_RESPONSE_BYTES as u64) + 1);
        limited
            .read_to_end(&mut body)
            .map_err(|e| HttpError::io(e, false))?;
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(HttpError::request("HTTP response body is too large"));
        }
        body
    };
    Ok(Response {
        status,
        headers,
        body,
    })
}

fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, HttpError> {
    let addresses: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| HttpError::connect(format!("could not resolve host {host}: {e}")))?
        .collect();
    if addresses.is_empty() {
        return Err(HttpError::connect(format!(
            "host {host} resolved to no addresses"
        )));
    }
    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) {
                    return Err(HttpError::new(
                        true,
                        true,
                        format!("connection to {address} timed out: {error}"),
                    ));
                }
                last_error = Some(error);
            }
        }
    }
    Err(HttpError::connect(format!(
        "connection to {host}:{port} failed: {}",
        last_error
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no address succeeded".to_string())
    )))
}

fn parse_status_line(line: &str) -> Result<StatusCode, HttpError> {
    let mut parts = line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| HttpError::request("empty HTTP status line"))?;
    if !version.starts_with("HTTP/") {
        return Err(HttpError::request("malformed HTTP status line"));
    }
    let code = parts
        .next()
        .ok_or_else(|| HttpError::request("HTTP status line has no status code"))?
        .parse::<u16>()
        .map_err(|_| HttpError::request("invalid HTTP status code"))?;
    Ok(StatusCode(code))
}

fn read_http_line<R: Read>(reader: &mut R) -> Result<String, std::io::Error> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = reader.read(&mut byte)?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed before HTTP response completed",
            ));
        }
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
        if buf.len() > MAX_LINE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP line is too long",
            ));
        }
    }
    while matches!(buf.last(), Some(b'\r')) {
        buf.pop();
    }
    String::from_utf8(buf)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "HTTP line is not UTF-8"))
}

fn read_chunked<R: Read>(reader: &mut R) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    loop {
        let line = read_http_line(reader).map_err(|e| HttpError::io(e, false))?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| HttpError::request("invalid HTTP chunk size"))?;
        if size == 0 {
            loop {
                let trailer = read_http_line(reader).map_err(|e| HttpError::io(e, false))?;
                if trailer.is_empty() {
                    break;
                }
            }
            break;
        }
        if body.len().saturating_add(size) > MAX_RESPONSE_BYTES {
            return Err(HttpError::request("HTTP response body is too large"));
        }
        let start = body.len();
        body.resize(start + size, 0);
        reader
            .read_exact(&mut body[start..])
            .map_err(|e| HttpError::io(e, false))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| HttpError::io(e, false))?;
        if crlf != *b"\r\n" {
            return Err(HttpError::request("malformed HTTP chunk terminator"));
        }
    }
    Ok(body)
}

fn build_target(url: &Url) -> String {
    let mut target = url.path().to_string();
    if target.is_empty() {
        target.push('/');
    }
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }
    target
}

fn encode_request(
    method: &str,
    target: &str,
    host_header: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<Vec<u8>, HttpError> {
    let mut normalized: Vec<(String, String)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for (name, value) in headers {
        if !is_token(name) || value.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err(HttpError::request("unsafe HTTP request header"));
        }
        let folded = name.to_ascii_lowercase();
        if seen.contains(&folded) {
            return Err(HttpError::request("duplicate HTTP request header"));
        }
        seen.push(folded);
        normalized.push((name.clone(), value.clone()));
    }
    let defaults = [
        ("Host".to_string(), host_header.to_string()),
        (
            "User-Agent".to_string(),
            "AnyShareBidirSync/0.1".to_string(),
        ),
        ("Accept".to_string(), "*/*".to_string()),
        ("Connection".to_string(), "close".to_string()),
    ];
    for (name, value) in defaults {
        if !seen.contains(&name.to_ascii_lowercase()) {
            normalized.push((name, value));
        }
    }
    if let Some(body) = body {
        if !seen.contains(&"content-length".to_string()) {
            normalized.push(("Content-Length".to_string(), body.len().to_string()));
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(format!("{method} {target} HTTP/1.1\r\n").as_bytes());
    for (name, value) in normalized {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    if let Some(body) = body {
        out.extend_from_slice(body);
    }
    Ok(out)
}

fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn build_ssl_context(
    cfg: &UserConfig,
    verify_host: &str,
) -> Result<Option<Arc<SslContext>>, CoreError> {
    if Url::parse(&cfg.server_url)
        .map(|origin| origin.scheme() != "https")
        .unwrap_or(false)
    {
        return Ok(None);
    }
    // Reuse the pin validator for exact fingerprint/PEM error semantics.
    if cfg.tls_pinned_leaf_certificate.is_some() {
        let _ = tls::PinnedVerifier::from_config(cfg)?;
    }
    let mut builder = SslContextBuilder::new(SslMethod::tls_client())
        .map_err(|e| CoreError::runtime(format!("TLS context setup failed: {e}")))?;
    // Deployment AnyShare endpoints negotiate only TLS 1.2 (with CBC suites);
    // offering TLS 1.3 makes some of them abort the handshake with EOF/alert 40.
    builder.set_options(SslOptions::NO_TLSV1_3);
    builder.set_verify(SslVerifyMode::PEER);
    if let Some(cert_path) = cfg.tls_pinned_leaf_certificate.as_deref() {
        builder.set_ca_file(cert_path).map_err(|e| {
            CoreError::value(format!("pinned TLS certificate could not be read: {e}"))
        })?;
        builder
            .verify_param_mut()
            .set_flags(X509VerifyFlags::PARTIAL_CHAIN)
            .map_err(|e| CoreError::runtime(format!("TLS verify flags failed: {e}")))?;
        builder
            .verify_param_mut()
            .set_hostflags(X509CheckFlags::NEVER_CHECK_SUBJECT);
    } else if let Some(path) = cfg.ca_bundle.as_deref() {
        let pem = std::fs::read_to_string(path)
            .map_err(|_| CoreError::value("CA bundle could not be read"))?;
        let certs = X509::stack_from_pem(pem.as_bytes())
            .map_err(|e| CoreError::value(format!("bad CA pem: {e}")))?;
        if certs.is_empty() {
            return Err(CoreError::value("CA bundle contained no certificates"));
        }
        builder
            .set_ca_file(path)
            .map_err(|e| CoreError::value(format!("bad CA: {e}")))?;
        builder
            .verify_param_mut()
            .set_hostflags(X509CheckFlags::NEVER_CHECK_SUBJECT);
    } else {
        builder
            .set_default_verify_paths()
            .map_err(|e| CoreError::runtime(format!("system CA paths unavailable: {e}")))?;
        builder
            .verify_param_mut()
            .set_hostflags(X509CheckFlags::NEVER_CHECK_SUBJECT);
    }
    match verify_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            builder
                .verify_param_mut()
                .set_ip(IpAddr::V4(ip))
                .map_err(|e| {
                    CoreError::runtime(format!("TLS IP verification setup failed: {e}"))
                })?;
        }
        Ok(IpAddr::V6(ip)) => {
            builder
                .verify_param_mut()
                .set_ip(IpAddr::V6(ip))
                .map_err(|e| {
                    CoreError::runtime(format!("TLS IP verification setup failed: {e}"))
                })?;
        }
        Err(_) => {
            builder
                .verify_param_mut()
                .set_host(verify_host)
                .map_err(|e| {
                    CoreError::runtime(format!("TLS host verification setup failed: {e}"))
                })?;
        }
    }
    let context = builder.build();
    Ok(Some(Arc::new(context)))
}

/// Resolves the certificate SAN origin used for HTTP Host/TLS verification when
/// the user dials a NAT/forwarded origin whose host is absent from the leaf SAN.
/// This never changes the user-visible `server_url` or the TCP dial address.
pub fn cert_origin_host(cfg: &UserConfig, user_host: &str) -> Option<String> {
    // Only NAT IP-literal dial origins may map to a certificate SAN origin;
    // configured DNS hostnames must still fail closed on SAN mismatch.
    if user_host.parse::<IpAddr>().is_err() || cfg.connect_to_host.is_none() {
        return None;
    }
    let pem = cfg
        .tls_pinned_leaf_certificate
        .as_deref()
        .and_then(|path| std::fs::read_to_string(path).ok())?;
    let (_, san, _, _) = certificate_summary_from_pem(&pem).ok()?;
    let origin = select_cert_origin_host(user_host, &san);
    if origin.eq_ignore_ascii_case(user_host) {
        None
    } else {
        Some(origin)
    }
}

pub fn build_client(cfg: &UserConfig, timeout: Duration) -> Result<HttpClient, CoreError> {
    let origin = Url::parse(&cfg.server_url)
        .map_err(|e| CoreError::value(format!("invalid server_url: {e}")))?;
    let origin_host = origin.host().map(|host| match host {
        Host::Domain(domain) => domain.to_string(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    });
    let host_override = origin_host
        .as_deref()
        .and_then(|host| cert_origin_host(cfg, host));
    let verify_host = host_override
        .as_deref()
        .or(origin_host.as_deref())
        .ok_or_else(|| CoreError::value("server_url must include a host"))?;
    let ssl = build_ssl_context(cfg, verify_host)?;
    Ok(HttpClient {
        inner: Arc::new(HttpClientInner {
            ssl,
            origin_host,
            host_override,
            connect_to_host: cfg.connect_to_host.clone(),
            default_timeout: timeout,
            tls_pinned_sha256: cfg.tls_pinned_leaf_sha256.clone(),
        }),
    })
}

pub fn build_blocking_client(cfg: &UserConfig, timeout: Duration) -> Result<HttpClient, CoreError> {
    build_client(cfg, timeout)
}

pub fn probe_server_tls(
    server_url: &str,
    timeout: Duration,
) -> crate::error::CoreResult<TlsProbeResult> {
    let parsed = Url::parse(server_url.trim())
        .map_err(|e| CoreError::value(format!("invalid server URL: {e}")))?;
    if parsed.scheme().to_lowercase() != "https" {
        return Err(CoreError::value(
            "server URL must use HTTPS and include a host",
        ));
    }
    if parsed.username() != "" || parsed.password().is_some() {
        return Err(CoreError::value(
            "server URL must not contain credentials, query, or fragment",
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(CoreError::value(
            "server URL must not contain credentials, query, or fragment",
        ));
    }
    let path = parsed.path();
    if !path.is_empty() && path != "/" {
        return Err(CoreError::value(
            "server URL must be an origin without a path",
        ));
    }
    let host = parsed
        .host()
        .ok_or_else(|| CoreError::value("server URL must include a host"))?;
    let host_str = match &host {
        Host::Domain(domain) => domain.to_string(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };
    let port = parsed.port().unwrap_or(443);

    let netloc = if host_str.contains(':') && !host_str.starts_with('[') {
        format!("[{}]", host_str)
    } else {
        host_str.clone()
    };
    let netloc = if port != 443 {
        format!("{}:{}", netloc, port)
    } else {
        netloc
    };
    let connect_url = format!("https://{}", netloc);
    let connect_host = host_str.clone();

    // System trust first.
    match openssl_system_handshake(&connect_host, port, timeout, &host_str) {
        Ok((cert, _peer_ip)) => {
            let (fp, san, pem) = extract_certificate(&cert)?;
            return Ok(TlsProbeResult::TrustedBySystem {
                sha256_fingerprint: fp,
                san_entries: san,
                leaf_pem: pem,
            });
        }
        Err(err) => {
            let msg = err.to_string().to_lowercase();
            let not_connected = msg.contains("connection refused")
                || msg.contains("timed out")
                || msg.contains("could not connect")
                || msg.contains("no route to host");
            if not_connected {
                return Err(err);
            }
            // Always fall through to the metadata-only probe: a server may
            // reject the verified client hello (or close the connection on a
            // transient handshake error) while still exposing its leaf cert.
        }
    }

    // Metadata-only handshake (no HTTP, no credentials).
    let (cert, peer_ip) = openssl_metadata_handshake(&connect_host, port, timeout, &host_str)?;
    let (fp, san, pem) = extract_certificate(&cert)?;
    let not_before = format!("{}", cert.not_before());
    let not_after = format!("{}", cert.not_after());
    let connect_to_host = Some(peer_ip.to_string());

    Ok(TlsProbeResult::RequiresTofu {
        connect_url,
        connect_host,
        connect_to_host,
        san_entries: san,
        sha256_fingerprint: fp,
        not_before,
        not_after,
        leaf_pem: pem,
    })
}

fn openssl_system_handshake(
    connect_host: &str,
    port: u16,
    timeout: Duration,
    sni_host: &str,
) -> Result<(X509, IpAddr), CoreError> {
    let tcp = connect_tcp(connect_host, port, timeout).map_err(|e| CoreError::os(e.to_string()))?;
    let peer_ip = tcp
        .peer_addr()
        .map(|addr| addr.ip())
        .or_else(|_| connect_host.parse::<IpAddr>())
        .map_err(|e| CoreError::os(format!("could not determine remote peer IP: {e}")))?;
    let mut builder = SslContextBuilder::new(SslMethod::tls_client())
        .map_err(|e| CoreError::runtime(format!("TLS context setup failed: {e}")))?;
    // Deployment AnyShare endpoints negotiate only TLS 1.2 (with CBC suites);
    // offering TLS 1.3 makes some of them abort the handshake with EOF/alert 40.
    builder.set_options(SslOptions::NO_TLSV1_3);
    builder.set_verify(SslVerifyMode::PEER);
    builder
        .set_default_verify_paths()
        .map_err(|e| CoreError::runtime(format!("system CA paths unavailable: {e}")))?;
    if let Ok(path) = std::env::var("SSL_CERT_FILE") {
        if !path.is_empty() {
            let _ = builder.set_ca_file(&path);
        }
    }
    if let Ok(ip) = sni_host.parse::<IpAddr>() {
        builder
            .verify_param_mut()
            .set_ip(ip)
            .map_err(|e| CoreError::runtime(format!("TLS IP verification setup failed: {e}")))?;
    } else {
        builder
            .verify_param_mut()
            .set_host(sni_host)
            .map_err(|e| CoreError::runtime(format!("TLS host verification setup failed: {e}")))?;
    }
    let ctx = builder.build();
    let mut ssl =
        Ssl::new(&ctx).map_err(|e| CoreError::runtime(format!("TLS setup failed: {e}")))?;
    if sni_host.parse::<IpAddr>().is_err() {
        ssl.set_hostname(sni_host)
            .map_err(|e| CoreError::runtime(format!("TLS SNI setup failed: {e}")))?;
    }
    let stream = ssl.connect(tcp).map_err(|e| match e {
        HandshakeError::SetupFailure(err) => CoreError::runtime(format!("TLS setup failed: {err}")),
        HandshakeError::Failure(mid) => {
            CoreError::runtime(format!("TLS handshake failed: {}", mid.error()))
        }
        HandshakeError::WouldBlock(_) => CoreError::runtime("TLS handshake would block"),
    })?;
    let cert = stream
        .ssl()
        .peer_certificate()
        .ok_or_else(|| CoreError::runtime("TLS handshake produced no peer certificate"))?;
    Ok((cert, peer_ip))
}

fn openssl_metadata_handshake(
    connect_host: &str,
    port: u16,
    timeout: Duration,
    sni_host: &str,
) -> Result<(X509, IpAddr), CoreError> {
    let tcp = connect_tcp(connect_host, port, timeout).map_err(|e| CoreError::os(e.to_string()))?;
    let peer_ip = tcp
        .peer_addr()
        .map(|addr| addr.ip())
        .or_else(|_| connect_host.parse::<IpAddr>())
        .map_err(|e| CoreError::os(format!("could not determine remote peer IP: {e}")))?;
    let mut builder = SslContextBuilder::new(SslMethod::tls_client())
        .map_err(|e| CoreError::runtime(format!("TLS context setup failed: {e}")))?;
    // Deployment AnyShare endpoints negotiate only TLS 1.2 (with CBC suites);
    // offering TLS 1.3 makes some of them abort the handshake with EOF/alert 40.
    builder.set_options(SslOptions::NO_TLSV1_3);
    builder.set_verify(SslVerifyMode::NONE);
    let ctx = builder.build();
    let mut ssl =
        Ssl::new(&ctx).map_err(|e| CoreError::runtime(format!("TLS setup failed: {e}")))?;
    if sni_host.parse::<IpAddr>().is_err() {
        let _ = ssl.set_hostname(sni_host);
    }
    let stream = ssl.connect(tcp).map_err(|e| match e {
        HandshakeError::SetupFailure(err) => CoreError::runtime(format!("TLS setup failed: {err}")),
        HandshakeError::Failure(mid) => {
            CoreError::runtime(format!("TLS handshake failed: {}", mid.error()))
        }
        HandshakeError::WouldBlock(_) => CoreError::runtime("TLS handshake would block"),
    })?;
    let cert = stream
        .ssl()
        .peer_certificate()
        .ok_or_else(|| CoreError::runtime("TLS handshake produced no peer certificate"))?;
    Ok((cert, peer_ip))
}

pub fn openssl_metadata_certificate(
    connect_host: &str,
    port: u16,
    timeout: Duration,
    sni_host: &str,
) -> Result<X509, CoreError> {
    Ok(openssl_metadata_handshake(connect_host, port, timeout, sni_host)?.0)
}

pub fn extract_certificate(cert: &X509) -> Result<(String, Vec<String>, String), CoreError> {
    let der = cert
        .to_der()
        .map_err(|e| CoreError::runtime(format!("certificate encode failed: {e}")))?;
    let fp = hex_lower(&Sha256::digest(&der));
    let pem = String::from_utf8(
        cert.to_pem()
            .map_err(|e| CoreError::runtime(format!("certificate PEM encode failed: {e}")))?,
    )
    .map_err(|e| CoreError::runtime(format!("certificate PEM was not UTF-8: {e}")))?;
    let mut san_entries = Vec::new();
    if let Some(san) = cert.subject_alt_names() {
        for gn in san.iter() {
            if let Some(dns) = gn.dnsname() {
                san_entries.push(dns.to_string());
            }
            if let Some(ip) = gn.ipaddress() {
                let rendered = match ip.len() {
                    4 => Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string(),
                    16 => {
                        let mut bytes = [0u8; 16];
                        bytes.copy_from_slice(ip);
                        Ipv6Addr::from(bytes).to_string()
                    }
                    _ => hex_lower(ip),
                };
                san_entries.push(rendered);
            }
            if let Some(uri) = gn.uri() {
                san_entries.push(uri.to_string());
            }
            if let Some(email) = gn.email() {
                san_entries.push(email.to_string());
            }
        }
    }
    Ok((fp, san_entries, pem))
}

pub fn certificate_summary_from_pem(
    pem: &str,
) -> crate::error::CoreResult<(String, Vec<String>, String, String)> {
    let cert = X509::from_pem(pem.as_bytes())
        .map_err(|e| crate::error::CoreError::runtime(format!("certificate parse failed: {e}")))?;
    let (fp, san, _) = extract_certificate(&cert)?;
    Ok((
        fp,
        san,
        format!("{}", cert.not_before()),
        format!("{}", cert.not_after()),
    ))
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Picks the origin hostname/IP that matches the server certificate's SAN so
/// TLS verification and canonical OAuth origins match behind NAT/port-forwarding.
pub fn select_cert_origin_host(dial_host: &str, san_entries: &[String]) -> String {
    if san_entries
        .iter()
        .any(|entry| entry.eq_ignore_ascii_case(dial_host))
    {
        return dial_host.to_string();
    }
    if let Some(ip) = san_entries
        .iter()
        .find(|entry| entry.parse::<IpAddr>().is_ok())
    {
        return ip.clone();
    }
    if let Some(dns) = san_entries
        .iter()
        .find(|entry| !entry.is_empty() && entry.parse::<IpAddr>().is_err())
    {
        return dns.clone();
    }
    dial_host.to_string()
}

/// Formats an HTTPS origin URL, bracketing IPv6 addresses and omitting `:443`.
pub fn build_origin_url(host: &str, port: u16) -> String {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    let formatted_host = if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_string()
    };
    if port == 443 {
        format!("https://{formatted_host}")
    } else {
        format!("https://{formatted_host}:{port}")
    }
}

/// Resolves a host or IP literal to a canonical IP address string for `connect_to_host`.
pub fn resolve_dial_ip(host: &str, port: u16) -> Option<String> {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    format!("{bare}:{port}")
        .to_socket_addrs()
        .ok()
        .and_then(|mut addrs| addrs.next())
        .map(|addr| addr.ip().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ssl::SslAcceptor;
    use rcgen::{CertificateParams, KeyPair, SanType};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn nat_origin_selection_and_url_formatting() {
        assert_eq!(
            select_cert_origin_host(
                "198.51.100.12",
                &["192.0.2.10".into(), "as.internal".into()]
            ),
            "192.0.2.10"
        );
        assert_eq!(
            select_cert_origin_host(
                "as.example.edu",
                &["as.example.edu".into(), "192.0.2.10".into()]
            ),
            "as.example.edu"
        );
        assert_eq!(
            select_cert_origin_host("198.51.100.12", &["as.internal".into()]),
            "as.internal"
        );
        assert_eq!(build_origin_url("192.0.2.10", 443), "https://192.0.2.10");
        assert_eq!(
            build_origin_url("192.0.2.10", 43443),
            "https://192.0.2.10:43443"
        );
        assert_eq!(build_origin_url("::1", 43443), "https://[::1]:43443");
    }

    #[test]
    fn nat_probe_returns_dialed_ip_for_connect_to_host_while_origin_uses_san() {
        let mut params = CertificateParams::default();
        params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
        let key_pair = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let pem = cert.pem();
        let key_pem = key_pair.serialize_pem();

        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("leaf.pem");
        let key_path = dir.path().join("leaf.key");
        std::fs::write(&cert_path, &pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();

        let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acceptor
            .set_certificate_file(&cert_path, openssl::ssl::SslFiletype::PEM)
            .unwrap();
        acceptor
            .set_private_key_file(&key_path, openssl::ssl::SslFiletype::PEM)
            .unwrap();
        let acceptor = Arc::new(acceptor.build());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for tcp in listener.incoming().take(3).flatten() {
                if let Ok(mut ssl) = acceptor.accept(tcp) {
                    let mut buf = [0u8; 512];
                    if let Ok(n) = ssl.read(&mut buf) {
                        let req = String::from_utf8_lossy(&buf[..n]);
                        assert!(
                            req.contains(&format!("Host: 192.0.2.10:{port}")),
                            "expected SAN origin Host header, got {req}"
                        );
                    }
                    let _ = ssl.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                    let _ = ssl.shutdown();
                }
            }
        });

        let probe_url = build_origin_url("127.0.0.1", port);
        let probe = probe_server_tls(&probe_url, Duration::from_secs(5)).unwrap();
        let (san, fp, dial_ip) = match probe {
            TlsProbeResult::RequiresTofu {
                san_entries,
                sha256_fingerprint,
                connect_to_host,
                ..
            } => (san_entries, sha256_fingerprint, connect_to_host),
            other => panic!("expected RequiresTofu, got {other:?}"),
        };
        assert_eq!(dial_ip.as_deref(), Some("127.0.0.1"));
        assert!(san.contains(&"192.0.2.10".to_string()));

        // User-facing server_url stays on the dialed origin; SAN mapping is
        // applied only on the wire (HTTP Host + TLS verification).
        let effective_url = probe_url.clone();
        assert_eq!(effective_url, format!("https://127.0.0.1:{port}"));

        let cfg = UserConfig {
            server_url: effective_url.clone(),
            username: "tester".into(),
            local_root: dir.path().display().to_string(),
            auth_mode: "web-oauth".into(),
            remote_root_docid: None,
            ca_bundle: None,
            tls_pinned_leaf_certificate: Some(cert_path.display().to_string()),
            tls_pinned_leaf_sha256: Some(fp),
            connect_to_host: dial_ip,
            notice_accepted_version: 1,
            poll_interval_seconds: 30,
            max_file_mib: 64,
            version: 1,
            sync_mode: "versioned".into(),
        };

        assert_eq!(
            cert_origin_host(&cfg, "127.0.0.1").as_deref(),
            Some("192.0.2.10")
        );
        let client = build_client(&cfg, Duration::from_secs(5)).unwrap();
        let resp = client.get(&format!("{effective_url}/ping")).send().unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.text().unwrap(), "ok");
        server.join().unwrap();
    }
}
