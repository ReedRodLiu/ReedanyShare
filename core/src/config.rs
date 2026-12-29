use crate::error::CoreError;
use serde::{Deserialize, Serialize};
use std::env;
use std::path::{Component, Path, PathBuf};
use url::Url;

const CONFIG_VERSION: i64 = 1;
const AUTH_MODES: [&str; 2] = ["eac-user", "web-oauth"];
const SYNC_MODES: [&str; 2] = ["direct", "versioned"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct UserConfig {
    pub server_url: String,
    pub username: String,
    pub local_root: String,
    #[serde(default = "default_auth_mode")]
    pub auth_mode: String,
    #[serde(default)]
    pub remote_root_docid: Option<String>,
    #[serde(default)]
    pub ca_bundle: Option<String>,
    #[serde(default)]
    pub tls_pinned_leaf_certificate: Option<String>,
    #[serde(default)]
    pub tls_pinned_leaf_sha256: Option<String>,
    #[serde(default)]
    pub connect_to_host: Option<String>,
    #[serde(default)]
    pub notice_accepted_version: i64,
    #[serde(default = "default_poll_interval")]
    pub poll_interval_seconds: i64,
    #[serde(default = "default_max_file_mib")]
    pub max_file_mib: i64,
    #[serde(default = "default_version")]
    pub version: i64,
    #[serde(default = "default_sync_mode")]
    pub sync_mode: String,
}

fn default_auth_mode() -> String {
    "eac-user".into()
}
fn default_poll_interval() -> i64 {
    30
}
fn default_max_file_mib() -> i64 {
    64
}
fn default_version() -> i64 {
    1
}
fn default_sync_mode() -> String {
    "direct".into()
}

impl UserConfig {
    pub fn safe_summary(&self) -> serde_json::Value {
        serde_json::json!({
            "server_url": self.server_url,
            "username_configured": !self.username.trim().is_empty(),
            "local_root": self.local_root,
            "auth_mode": self.auth_mode,
            "sync_mode": self.sync_mode,
            "versioned_sync": self.sync_mode == "versioned",
            "remote_root_configured": self.remote_root_docid.is_some(),
            "poll_interval_seconds": self.poll_interval_seconds,
            "max_file_mib": self.max_file_mib,
            "tls_verification": true,
            "custom_ca_configured": self.ca_bundle.is_some(),
            "pinned_tls_configured": self.tls_pinned_leaf_certificate.is_some(),
            "mapped_connect_target_configured": self.connect_to_host.is_some(),
            "version": self.version,
            "notice_accepted_version": self.notice_accepted_version,
            "tls_pinned_leaf_sha256": self.tls_pinned_leaf_sha256,
        })
    }

    pub fn validate_and_normalize(&mut self) -> Result<(), CoreError> {
        self.validate_and_normalize_inner(false)
    }

    /// Validates a configuration written during GUI onboarding, where the
    /// username is filled at login and the dedicated versioned sync root is
    /// bound only after login. CLI configuration remains strict.
    pub fn validate_and_normalize_onboarding(&mut self) -> Result<(), CoreError> {
        self.validate_and_normalize_inner(true)
    }

    fn validate_and_normalize_inner(&mut self, allow_incomplete: bool) -> Result<(), CoreError> {
        self.server_url = canonical_server_origin(&self.server_url)?;
        if !self.username.is_string_nonempty() && !allow_incomplete {
            return Err(CoreError::value("username is required"));
        }
        if !self.local_root.is_string_nonempty() {
            return Err(CoreError::value("local root is required"));
        }
        if !AUTH_MODES.contains(&self.auth_mode.as_str()) {
            return Err(CoreError::value(
                "authentication mode must be 'eac-user' or 'web-oauth'",
            ));
        }
        if !SYNC_MODES.contains(&self.sync_mode.as_str()) {
            return Err(CoreError::value(
                "sync mode must be 'direct' or 'versioned'",
            ));
        }
        let expanded = expand_home(&self.local_root);
        if !expanded.is_absolute() {
            return Err(CoreError::value("local root must be an absolute path"));
        }
        self.local_root = normalize_path(&expanded).display().to_string();

        if let Some(r) = &self.remote_root_docid {
            if !r.starts_with("gns://") {
                return Err(CoreError::value(
                    "remote root must be an AnyShare gns:// document id",
                ));
            }
        }
        if self.sync_mode == "versioned" && self.remote_root_docid.is_none() && !allow_incomplete {
            return Err(CoreError::value(
                "versioned sync requires a dedicated remote root",
            ));
        }
        if let Some(ca) = &self.ca_bundle {
            let expanded = expand_home(ca);
            if !expanded.is_absolute() {
                return Err(CoreError::value("CA bundle path must be absolute"));
            }
            self.ca_bundle = Some(normalize_path(&expanded).display().to_string());
        }

        let pin_values = [
            self.tls_pinned_leaf_certificate.clone(),
            self.tls_pinned_leaf_sha256.clone(),
            self.connect_to_host.clone(),
        ];
        let any = pin_values.iter().any(|v| v.is_some());
        let all = pin_values.iter().all(|v| v.is_some());
        if any && !all {
            return Err(CoreError::value(
                "pinned TLS certificate, SHA-256, and connect target must be configured together",
            ));
        }
        if any && self.ca_bundle.is_some() {
            return Err(CoreError::value(
                "configure either a CA bundle or a pinned leaf certificate, not both",
            ));
        }
        if let Some(cert) = &self.tls_pinned_leaf_certificate {
            let expanded = expand_home(cert);
            if !expanded.is_absolute() {
                return Err(CoreError::value(
                    "pinned TLS certificate path must be absolute",
                ));
            }
            self.tls_pinned_leaf_certificate =
                Some(normalize_path(&expanded).display().to_string());
        }
        if let Some(fp) = &self.tls_pinned_leaf_sha256 {
            if fp.len() != 64 || !fp.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(CoreError::value(
                    "pinned TLS SHA-256 must contain 64 hexadecimal characters",
                ));
            }
            self.tls_pinned_leaf_sha256 = Some(fp.to_lowercase());
        }
        if let Some(target) = &self.connect_to_host {
            let normalized = normalize_ip(target, "pinned TLS connect target")?;
            self.connect_to_host = Some(normalized);
        }
        if self.poll_interval_seconds < 2 || self.poll_interval_seconds > 3600 {
            return Err(CoreError::value(
                "poll interval must be between 2 and 3600 seconds",
            ));
        }
        // bool-as-int strictness is enforced at parse time in load_config.
        if self.max_file_mib < 1 || self.max_file_mib > 256 {
            return Err(CoreError::value(
                "maximum file size must be between 1 and 256 MiB",
            ));
        }
        if self.version != CONFIG_VERSION {
            return Err(CoreError::value("unsupported configuration version"));
        }
        Ok(())
    }
}

trait StrExt {
    fn is_string_nonempty(&self) -> bool;
}
impl StrExt for String {
    fn is_string_nonempty(&self) -> bool {
        !self.trim().is_empty()
    }
}
impl StrExt for str {
    fn is_string_nonempty(&self) -> bool {
        !self.trim().is_empty()
    }
}

pub fn canonical_server_origin(value: &str) -> Result<String, CoreError> {
    if !value.is_string_nonempty() {
        return Err(CoreError::value("server URL is required"));
    }
    let parsed = Url::parse(value.trim()).map_err(|e| {
        // distinguish invalid port
        let msg = e.to_string();
        if msg.contains("invalid port") || msg.contains("invalid port number") {
            CoreError::value("server URL contains an invalid port")
        } else {
            CoreError::value("server URL must use HTTPS and include a host")
        }
    })?;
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
    let raw_host = match parsed.host_str() {
        Some(h) if !h.is_empty() => h.to_lowercase(),
        _ => {
            return Err(CoreError::value(
                "server URL must use HTTPS and include a host",
            ))
        }
    };
    let host = raw_host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&raw_host)
        .to_string();
    // invalid port already handled by Url::parse; but ensure port parse
    let port = parsed.port();
    // Url::port returns None if default or absent; if explicit 443, port() returns Some(443)? Actually url crate returns Some if explicitly specified? Let's handle string? We'll trust.
    let netloc = if host.contains(':') {
        format!("[{}]", host)
    } else {
        host
    };
    let netloc = if let Some(p) = port {
        if p != 443 {
            format!("{}:{}", netloc, p)
        } else {
            netloc
        }
    } else {
        netloc
    };
    Ok(format!("https://{}", netloc))
}

fn normalize_ip(value: &str, label: &str) -> Result<String, CoreError> {
    let v = value.trim();
    if v.is_empty() {
        return Err(CoreError::value(format!("{} must be an IP address", label)));
    }
    if v.contains('%') {
        return Err(CoreError::value(format!(
            "{} must not include an IPv6 scope id",
            label
        )));
    }
    // parse using std
    let ip: std::net::IpAddr = v
        .parse()
        .map_err(|_| CoreError::value(format!("{} must be an IP address", label)))?;
    // reject scope id (std parse may accept? check string)
    let s = ip.to_string();
    if s.contains('%') {
        return Err(CoreError::value(format!(
            "{} must not include an IPv6 scope id",
            label
        )));
    }
    Ok(s)
}

fn expand_home(value: &str) -> PathBuf {
    if value == "~" {
        home_dir()
    } else if let Some(rest) = value.strip_prefix("~/") {
        home_dir().join(rest)
    } else {
        PathBuf::from(value)
    }
}

fn home_dir() -> PathBuf {
    if let Ok(h) = env::var("HOME") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    if let Ok(h) = env::var("USERPROFILE") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    PathBuf::from(".")
}

/// Mirrors Python `Path.resolve(strict=False)`: walk the path component by
/// component, canonicalising every prefix that exists so symlinks are resolved
/// before `..` is applied, and cleaning any non-existent tail lexically.
fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                _ => out.push(".."),
            },
            Component::RootDir | Component::Prefix(_) => {
                out.push(comp.as_os_str());
            }
            Component::Normal(part) => {
                out.push(part);
                if let Ok(canon) = std::fs::canonicalize(&out) {
                    out = strip_verbatim_prefix(canon);
                }
            }
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

#[cfg(windows)]
fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    const PREFIX: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    if !wide.starts_with(&PREFIX) {
        return path;
    }
    let rest = &wide[PREFIX.len()..];
    const UNC_PREFIX: [u16; 4] = [b'U' as u16, b'N' as u16, b'C' as u16, b'\\' as u16];
    if rest.starts_with(&UNC_PREFIX) {
        let mut rebuilt = vec![b'\\' as u16, b'\\' as u16];
        rebuilt.extend_from_slice(&rest[UNC_PREFIX.len()..]);
        return PathBuf::from(OsString::from_wide(&rebuilt));
    }
    PathBuf::from(OsString::from_wide(rest))
}

#[cfg(not(windows))]
fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    path
}

pub fn app_data_directory() -> PathBuf {
    if let Ok(local) = env::var("LOCALAPPDATA") {
        if !local.is_empty() {
            return strip_verbatim_prefix(PathBuf::from(local)).join("AnyShareBidirSync");
        }
    }
    if let Ok(roaming) = env::var("APPDATA") {
        if !roaming.is_empty() {
            return strip_verbatim_prefix(PathBuf::from(roaming)).join("AnyShareBidirSync");
        }
    }
    home_dir().join(".anyshare-bidir-sync")
}

pub fn default_config_path() -> PathBuf {
    app_data_directory().join("config.json")
}

pub fn default_state_path(sync_mode: &str) -> PathBuf {
    if sync_mode == "versioned" {
        app_data_directory().join("state.versioned.sqlite3")
    } else {
        app_data_directory().join("state.sqlite3")
    }
}

pub fn default_log_path() -> PathBuf {
    app_data_directory().join("logs").join("sync.log")
}

pub fn save_config(config: &mut UserConfig, path: Option<&Path>) -> Result<PathBuf, CoreError> {
    config.validate_and_normalize()?;
    let config_path = path
        .map(|p| p.to_path_buf())
        .unwrap_or_else(default_config_path);
    let value = serde_json::to_value(&*config)
        .map_err(|e| CoreError::runtime(format!("failed to encode configuration: {e}")))?;
    let mut data = serde_json::to_vec_pretty(&value)
        .map_err(|e| CoreError::runtime(format!("failed to encode configuration: {e}")))?;
    data.push(b'\n');
    if let Some(parent) = config_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(CoreError::from)?;
        }
    }
    let tmp = config_path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
    {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp).map_err(CoreError::from)?;
        file.write_all(&data).map_err(CoreError::from)?;
        file.flush().map_err(CoreError::from)?;
        file.sync_all().map_err(CoreError::from)?;
    }
    if let Err(error) = std::fs::rename(&tmp, &config_path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(config_path)
}

pub fn save_pinned_certificate(data_dir: &Path, pem_bytes: &[u8]) -> Result<PathBuf, CoreError> {
    if data_dir.as_os_str().is_empty() {
        return Err(CoreError::value("data directory is required"));
    }
    std::fs::create_dir_all(data_dir).map_err(CoreError::from)?;
    let cert_path = data_dir.join("pinned-server.pem");
    let tmp = data_dir.join(format!(
        "pinned-server.pem.tmp-{}",
        uuid::Uuid::new_v4().simple()
    ));
    {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp).map_err(CoreError::from)?;
        file.write_all(pem_bytes).map_err(CoreError::from)?;
        file.flush().map_err(CoreError::from)?;
        file.sync_all().map_err(CoreError::from)?;
    }
    if let Err(error) = std::fs::rename(&tmp, &cert_path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&cert_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(cert_path)
}

pub fn load_config(path: Option<&Path>) -> Result<UserConfig, CoreError> {
    load_config_inner(path, false)
}

/// Loads a configuration that may still be in GUI onboarding (empty username
/// before login, no dedicated versioned root before root binding).
pub fn load_onboarding_config(path: Option<&Path>) -> Result<UserConfig, CoreError> {
    load_config_inner(path, true)
}

fn load_config_inner(path: Option<&Path>, allow_incomplete: bool) -> Result<UserConfig, CoreError> {
    let config_path = path
        .map(|p| p.to_path_buf())
        .unwrap_or_else(default_config_path);
    let raw = match std::fs::read_to_string(&config_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CoreError::not_found(
                "configuration is missing; run 'configure' first",
            ))
        }
        Err(_) => return Err(CoreError::value("configuration file could not be read")),
    };
    let parsed: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|_| CoreError::value("configuration file could not be read"))?;
    if !parsed.is_object() {
        return Err(CoreError::value("configuration must be a JSON object"));
    }
    let obj = parsed.as_object().unwrap();
    let allowed = [
        "version",
        "server_url",
        "username",
        "local_root",
        "auth_mode",
        "sync_mode",
        "remote_root_docid",
        "ca_bundle",
        "tls_pinned_leaf_certificate",
        "tls_pinned_leaf_sha256",
        "connect_to_host",
        "notice_accepted_version",
        "poll_interval_seconds",
        "max_file_mib",
    ];
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(CoreError::value(
                "configuration contains unsupported fields",
            ));
        }
    }

    // Manual extraction to preserve Python error semantics and strict types.
    let mut cfg = UserConfig {
        server_url: String::new(),
        username: String::new(),
        local_root: String::new(),
        auth_mode: default_auth_mode(),
        remote_root_docid: None,
        ca_bundle: None,
        tls_pinned_leaf_certificate: None,
        tls_pinned_leaf_sha256: None,
        connect_to_host: None,
        notice_accepted_version: 0,
        poll_interval_seconds: default_poll_interval(),
        max_file_mib: default_max_file_mib(),
        version: default_version(),
        sync_mode: default_sync_mode(),
    };

    // required fields
    match obj.get("server_url") {
        None => return Err(CoreError::value("configuration is missing required fields")),
        Some(v) => {
            cfg.server_url = v
                .as_str()
                .map(|s| s.to_string())
                .ok_or_else(|| CoreError::value("server URL is required"))?
        }
    }
    match obj.get("username") {
        None => {
            if !allow_incomplete {
                return Err(CoreError::value("configuration is missing required fields"));
            }
        }
        Some(v) => {
            cfg.username = v
                .as_str()
                .map(|s| s.to_string())
                .ok_or_else(|| CoreError::value("username is required"))?
        }
    }
    match obj.get("local_root") {
        None => return Err(CoreError::value("configuration is missing required fields")),
        Some(v) => {
            cfg.local_root = v
                .as_str()
                .map(|s| s.to_string())
                .ok_or_else(|| CoreError::value("local root is required"))?
        }
    }

    if let Some(v) = obj.get("auth_mode") {
        cfg.auth_mode = v.as_str().map(|s| s.to_string()).ok_or_else(|| {
            CoreError::value("authentication mode must be 'eac-user' or 'web-oauth'")
        })?;
    }
    if let Some(v) = obj.get("sync_mode") {
        cfg.sync_mode = v
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| CoreError::value("sync mode must be 'direct' or 'versioned'"))?;
    }
    if let Some(v) = obj.get("remote_root_docid") {
        if v.is_null() {
            cfg.remote_root_docid = None;
        } else {
            cfg.remote_root_docid = Some(v.as_str().map(|s| s.to_string()).ok_or_else(|| {
                CoreError::value("remote root must be an AnyShare gns:// document id")
            })?);
        }
    }
    if let Some(v) = obj.get("ca_bundle") {
        if v.is_null() {
            cfg.ca_bundle = None;
        } else {
            cfg.ca_bundle = Some(
                v.as_str()
                    .map(|s| s.to_string())
                    .ok_or_else(|| CoreError::value("CA bundle path must be absolute"))?,
            );
        }
    }
    if let Some(v) = obj.get("tls_pinned_leaf_certificate") {
        if v.is_null() {
            cfg.tls_pinned_leaf_certificate = None;
        } else {
            cfg.tls_pinned_leaf_certificate =
                Some(v.as_str().map(|s| s.to_string()).ok_or_else(|| {
                    CoreError::value("pinned TLS certificate path must be absolute")
                })?);
        }
    }
    if let Some(v) = obj.get("tls_pinned_leaf_sha256") {
        if v.is_null() {
            cfg.tls_pinned_leaf_sha256 = None;
        } else {
            cfg.tls_pinned_leaf_sha256 =
                Some(v.as_str().map(|s| s.to_string()).ok_or_else(|| {
                    CoreError::value("pinned TLS SHA-256 must contain 64 hexadecimal characters")
                })?);
        }
    }
    if let Some(v) = obj.get("connect_to_host") {
        if v.is_null() {
            cfg.connect_to_host = None;
        } else {
            cfg.connect_to_host = Some(v.as_str().map(|s| s.to_string()).ok_or_else(|| {
                CoreError::value("pinned TLS connect target must be an IP address")
            })?);
        }
    }
    if let Some(v) = obj.get("notice_accepted_version") {
        cfg.notice_accepted_version = v
            .as_i64()
            .ok_or_else(|| CoreError::value("notice accepted version must be an integer"))?;
    }
    if let Some(v) = obj.get("poll_interval_seconds") {
        cfg.poll_interval_seconds = v
            .as_i64()
            .ok_or_else(|| CoreError::value("poll interval must be an integer"))?;
    }
    if let Some(v) = obj.get("max_file_mib") {
        cfg.max_file_mib = v.as_i64().ok_or_else(|| {
            CoreError::value("maximum file size must be an integer number of MiB")
        })?;
    }
    if let Some(v) = obj.get("version") {
        // Python compares with `!= 1`, so `1` (int) and `1.0` (float) pass and
        // everything else, including non-numeric values, is an unsupported version.
        let is_one = match v {
            serde_json::Value::Bool(true) => true,
            serde_json::Value::Number(n) => {
                n.as_i64() == Some(1) || (n.as_f64() == Some(1.0) && n.as_i64().is_none())
            }
            _ => false,
        };
        if !is_one {
            return Err(CoreError::value("unsupported configuration version"));
        }
        cfg.version = 1;
    }

    if allow_incomplete {
        cfg.validate_and_normalize_onboarding()?;
    } else {
        cfg.validate_and_normalize()?;
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn canonical_server_origin_cases() {
        let cases = [
            ("https://Example.com/", "https://example.com"),
            ("https://example.com:443/", "https://example.com"),
            ("https://example.com:8443/", "https://example.com:8443"),
            ("https://[::1]:8443/", "https://[::1]:8443"),
        ];
        for (input, expected) in cases {
            assert_eq!(
                canonical_server_origin(input).unwrap(),
                expected,
                "{}",
                input
            );
        }
        let bad = [
            "",
            "http://example.com",
            "https://user:pass@example.com",
            "https://example.com/path",
            "https://example.com?x=1",
            "https://example.com#frag",
            "https://example.com:abc",
        ];
        for b in bad {
            assert!(
                canonical_server_origin(b).is_err(),
                "expected err for {}",
                b
            );
        }
    }

    #[test]
    fn normalize_ip_compressed_and_rejects_scope() {
        assert_eq!(normalize_ip("  127.0.0.1  ", "t").unwrap(), "127.0.0.1");
        assert_eq!(normalize_ip("::1", "t").unwrap(), "::1");
        assert!(normalize_ip("example.com", "t").is_err());
        assert!(normalize_ip("", "t").is_err());
        assert!(normalize_ip("fe80::1%eth0", "t").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn normalize_path_strips_windows_verbatim_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let normalized = normalize_path(dir.path());
        let text = normalized.to_string_lossy();
        assert!(
            !text.starts_with(r"\\?\"),
            "normalized path must be a regular Windows path: {}",
            text
        );
        assert_eq!(
            normalized.to_string_lossy().to_lowercase(),
            dir.path().to_string_lossy().to_lowercase()
        );
    }

    #[test]
    fn load_config_missing_and_unknown_fields() {
        let mut f = NamedTempFile::new().unwrap();
        write!(f, "{{}}").unwrap();
        let err = load_config(Some(f.path())).unwrap_err();
        assert_eq!(err.python_name(), "ValueError");

        let mut f = NamedTempFile::new().unwrap();
        write!(
            f,
            r#"{{"server_url":"https://x","username":"u","local_root":"/tmp","foo":1}}"#
        )
        .unwrap();
        let err = load_config(Some(f.path())).unwrap_err();
        assert_eq!(err.python_name(), "ValueError");

        let mut f = NamedTempFile::new().unwrap();
        write!(f, r#"{{"server_url":"https://x","username":"u","local_root":"/tmp","poll_interval_seconds":true}}"#).unwrap();
        let err = load_config(Some(f.path())).unwrap_err();
        assert_eq!(err.python_name(), "ValueError");
    }

    #[test]
    fn load_config_not_found() {
        let err = load_config(Some(std::path::Path::new("/no/such/config.json"))).unwrap_err();
        assert_eq!(err.python_name(), "FileNotFoundError");
    }

    #[test]
    fn legacy_config_defaults_notice_and_pinned_certificate_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let cert_path = dir.path().join("existing-leaf.pem");
        std::fs::write(
            &config_path,
            serde_json::json!({
                "server_url": "https://example.com",
                "username": "alice",
                "local_root": dir.path().join("sync"),
                "tls_pinned_leaf_certificate": cert_path,
                "tls_pinned_leaf_sha256": "a".repeat(64),
                "connect_to_host": "127.0.0.1"
            })
            .to_string(),
        )
        .unwrap();

        let mut cfg = load_config(Some(&config_path)).unwrap();
        assert_eq!(cfg.notice_accepted_version, 0);
        let summary = cfg.safe_summary();
        assert_eq!(summary["notice_accepted_version"], 0);
        assert_eq!(summary["tls_pinned_leaf_sha256"], "a".repeat(64));

        cfg.notice_accepted_version = 1;
        save_config(&mut cfg, Some(&config_path)).unwrap();
        let pin_path = save_pinned_certificate(dir.path(), b"synthetic certificate PEM\n").unwrap();
        assert_eq!(pin_path, dir.path().join("pinned-server.pem"));
        assert_eq!(
            std::fs::read(&pin_path).unwrap(),
            b"synthetic certificate PEM\n"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&config_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(&pin_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn onboarding_config_allows_empty_username_and_pending_sync_root() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let json = serde_json::json!({
            "version": 1,
            "server_url": "https://example.com:8443",
            "username": "",
            "local_root": dir.path().join("sync"),
            "auth_mode": "web-oauth",
            "sync_mode": "direct",
            "notice_accepted_version": 1,
            "tls_pinned_leaf_certificate": dir.path().join("pinned-server.pem"),
            "tls_pinned_leaf_sha256": "a".repeat(64),
            "connect_to_host": "127.0.0.1"
        });
        std::fs::write(&config_path, json.to_string()).unwrap();

        // CLI configuration remains strict; daemon onboarding accepts it.
        assert!(load_config(Some(&config_path)).is_err());
        let cfg = load_onboarding_config(Some(&config_path)).unwrap();
        assert_eq!(cfg.server_url, "https://example.com:8443");
        assert_eq!(cfg.sync_mode, "direct");
        assert_eq!(cfg.username, "");
    }
}
