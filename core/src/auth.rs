use crate::config::{self, UserConfig};
use crate::error::CoreError;
use crate::http;
use base64::Engine as _;
use pkcs1::DecodeRsaPublicKey;
use rsa::RsaPublicKey;
use serde_json::{json, Value};
use spki::DecodePublicKey;
use std::path::PathBuf;
use std::time::Duration;

const EAC_LOGIN_TIMEOUT_SECS: u64 = 60;
const EAC_DEFAULT_TIMEOUT_SECS: u64 = 20;

// Deployment sign-in keys are non-secret but environment-specific assets, so
// they are embedded only when present locally at build time (see core/build.rs).
// Public builds stay key-free and use ANYSHARE_SIGNIN_PUBLIC_KEY or a packaged
// key file at runtime.
const EMBEDDED_SIGNIN_WEB_PUBLIC_KEY: &str =
    include_str!(concat!(env!("OUT_DIR"), "/signin-web-public.pem"));
const EMBEDDED_SIGNIN_PUBLIC_KEY: &str =
    include_str!(concat!(env!("OUT_DIR"), "/signin-public.pem"));

pub fn resolve_password(
    _cfg: &UserConfig,
    credential_source: Option<&str>,
    password_env: Option<&str>,
) -> Result<String, CoreError> {
    let source = credential_source.unwrap_or("auto");
    match source {
        "environment" => {
            let name = password_env.unwrap_or("AS_BIDIR_PASSWORD");
            if name.is_empty()
                || !name
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_alphabetic() || c == '_')
                    .unwrap_or(false)
                || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return Err(CoreError::value(
                    "password environment variable name is invalid",
                ));
            }
            let value = std::env::var(name).map_err(|_| {
                CoreError::value("the selected password environment variable is not set")
            })?;
            if value.is_empty() {
                return Err(CoreError::value(
                    "the selected password environment variable is not set",
                ));
            }
            Ok(value)
        }
        "auto" => {
            if let Ok(Some(stored)) =
                crate::credentials::CredentialStore::new(&_cfg.server_url, &_cfg.username)
                    .read_password()
            {
                if !stored.is_empty() {
                    return Ok(stored);
                }
            }
            prompt_password()
        }
        "prompt" => prompt_password(),
        _ => Err(CoreError::value("invalid credential source")),
    }
}

fn prompt_password() -> Result<String, CoreError> {
    // The Windows Credential Manager backend is a later slice; on other
    // platforms `auto` and `prompt` both ask for the password interactively
    // with terminal echo disabled.
    let value = rpassword::prompt_password("AnyShare password (input is hidden): ")
        .map_err(|e| CoreError::os(e.to_string()))?;
    if value.is_empty() {
        return Err(CoreError::value("password must not be empty"));
    }
    Ok(value)
}

pub(crate) fn resolve_signin_public_key(auth_mode: &str) -> Result<PathBuf, CoreError> {
    if let Ok(p) = std::env::var("ANYSHARE_SIGNIN_PUBLIC_KEY") {
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    let name = if auth_mode == "web-oauth" {
        "signin-web-public.pem"
    } else {
        "signin-public.pem"
    };
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("Resources").join(name));
            candidates.push(dir.join(name));
            if let Some(macos_dir) = dir.parent() {
                candidates.push(macos_dir.join("Resources").join(name));
            }
        }
    }
    candidates.push(PathBuf::from("anyshare_bidir_sync/assets").join(name));
    candidates.push(PathBuf::from("../anyshare_bidir_sync/assets").join(name));
    for c in &candidates {
        if c.is_file() {
            return Ok(c.clone());
        }
    }
    Err(CoreError::runtime(
        "the packaged AnyShare sign-in public key is missing",
    ))
}

pub(crate) fn signin_public_key_pem(auth_mode: &str) -> Result<String, CoreError> {
    if let Ok(path) = resolve_signin_public_key(auth_mode) {
        if let Ok(pem) = std::fs::read_to_string(&path) {
            return Ok(pem);
        }
    }
    let embedded = if auth_mode == "web-oauth" {
        EMBEDDED_SIGNIN_WEB_PUBLIC_KEY
    } else {
        EMBEDDED_SIGNIN_PUBLIC_KEY
    };
    if embedded.is_empty() {
        return Err(CoreError::runtime(
            "the packaged AnyShare sign-in public key is missing",
        ));
    }
    Ok(embedded.to_string())
}

fn encrypt_password(cfg: &UserConfig, password: &str) -> Result<String, CoreError> {
    let pem = signin_public_key_pem(&cfg.auth_mode)?;
    let pub_key = RsaPublicKey::from_pkcs1_pem(&pem)
        .or_else(|_| RsaPublicKey::from_public_key_pem(&pem))
        .map_err(|_| CoreError::runtime("the packaged AnyShare sign-in public key is invalid"))?;
    let encrypted = pub_key
        .encrypt(
            &mut rsa::rand_core::OsRng,
            rsa::Pkcs1v15Encrypt,
            password.as_bytes(),
        )
        .map_err(|_| CoreError::runtime("the password could not be encrypted"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(encrypted))
}

struct AuthFailure {
    error: CoreError,
    phase: &'static str,
    exceptions: &'static str,
    status: Option<u16>,
}

impl AuthFailure {
    fn runtime(phase: &'static str, message: &str, status: Option<u16>) -> Self {
        Self {
            error: CoreError::runtime(message),
            phase,
            exceptions: "RuntimeError",
            status,
        }
    }
}

pub struct EacSession {
    cfg: UserConfig,
    password: String,
    client: http::HttpClient,
    token: Option<String>,
    userid: Option<String>,
    diagnostics: Vec<String>,
}

impl EacSession {
    pub fn new(cfg: UserConfig, password: String) -> Result<Self, CoreError> {
        let client = http::build_client(&cfg, Duration::from_secs(EAC_DEFAULT_TIMEOUT_SECS))?;
        Ok(Self {
            cfg,
            password,
            client,
            token: None,
            userid: None,
            diagnostics: Vec::new(),
        })
    }

    pub fn diagnostics(&self) -> &[String] {
        &self.diagnostics
    }

    pub fn token_id(&self) -> Option<&str> {
        self.token.as_deref()
    }

    pub fn user_id(&self) -> Option<&str> {
        self.userid.as_deref()
    }

    pub async fn authenticate(&mut self) -> Result<(), CoreError> {
        self.token = None;
        self.userid = None;
        if self.cfg.auth_mode == "web-oauth" {
            let token =
                crate::web_oauth::authenticate_with(&self.cfg, &self.password, &self.client)?;
            self.token = Some(token);
            return Ok(());
        }
        match self.authenticate_inner().await {
            Ok(()) => Ok(()),
            Err(failure) => {
                let status = failure
                    .status
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "none".to_string());
                let line = format!(
                    "independent user authentication failed (phase={}, exceptions={}, http_status={})",
                    failure.phase, failure.exceptions, status
                );
                tracing::warn!("{}", line);
                self.diagnostics.push(line);
                Err(failure.error)
            }
        }
    }

    async fn authenticate_inner(&mut self) -> Result<(), AuthFailure> {
        let timeout = Duration::from_secs(EAC_LOGIN_TIMEOUT_SECS);
        let url = format!(
            "{}/api/eacp/v1/auth1/getnew",
            self.cfg.server_url.trim_end_matches('/')
        );
        let encrypted = encrypt_password(&self.cfg, &self.password).map_err(|e| AuthFailure {
            error: e,
            phase: "eac.prepare_login",
            exceptions: "RuntimeError",
            status: None,
        })?;
        let payload = json!({
            "account": self.cfg.username,
            "deviceinfo": {"ostype": 4},
            "password": encrypted,
        });
        let body_str = serde_json::to_string(&payload).map_err(|_| {
            AuthFailure::runtime(
                "eac.prepare_login",
                "the login request could not be encoded",
                None,
            )
        })?;
        let response = self
            .client
            .post(&url)
            .header("Authorization", "Bearer null")
            .header("Content-Type", "text/plain;charset=utf-8")
            .body(body_str)
            .timeout(timeout)
            .send()
            .map_err(|e| AuthFailure {
                error: CoreError::named(
                    http::exception_name(&e),
                    format!(
                        "independent user authentication failed: {}",
                        http::exception_chain(&e)
                    ),
                ),
                phase: "eac.login_request",
                exceptions: http::exception_chain(&e),
                status: None,
            })?;
        let status_code = response.status().as_u16();
        if !(200..300).contains(&status_code) {
            return Err(AuthFailure::runtime(
                "eac.response_status",
                "AnyShare user authentication returned a non-success status",
                Some(status_code),
            ));
        }
        let text = response.text().map_err(|e| AuthFailure {
            error: CoreError::named(
                http::exception_name(&e),
                format!(
                    "independent user authentication failed: {}",
                    http::exception_chain(&e)
                ),
            ),
            phase: "eac.read_response",
            exceptions: http::exception_chain(&e),
            status: Some(status_code),
        })?;
        let body: Value = serde_json::from_str(&text).map_err(|_| {
            AuthFailure::runtime(
                "eac.parse_response",
                "AnyShare user authentication returned invalid JSON",
                Some(status_code),
            )
        })?;
        if !body.is_object() {
            return Err(AuthFailure::runtime(
                "eac.parse_response",
                "AnyShare user authentication returned invalid JSON",
                Some(status_code),
            ));
        }
        if body.get("issucceed") == Some(&Value::Bool(false)) {
            return Err(AuthFailure::runtime(
                "eac.validate_session",
                "AnyShare user authentication was rejected",
                Some(status_code),
            ));
        }
        let data = body.get("data").cloned().unwrap_or_else(|| body.clone());
        let data = data.as_object().ok_or_else(|| {
            AuthFailure::runtime(
                "eac.validate_session",
                "AnyShare user authentication returned an unexpected response",
                Some(status_code),
            )
        })?;
        let userid = data.get("userid").and_then(|v| v.as_str()).unwrap_or("");
        let tokenid = data.get("tokenid").and_then(|v| v.as_str()).unwrap_or("");
        if userid.trim().is_empty()
            || tokenid.trim().is_empty()
            || tokenid
                .chars()
                .any(|c| c as u32 <= 0x20 || c as u32 == 0x7F)
        {
            return Err(AuthFailure::runtime(
                "eac.validate_session",
                "AnyShare user authentication omitted its session credentials",
                Some(status_code),
            ));
        }
        self.token = Some(tokenid.to_string());
        self.userid = Some(userid.to_string());
        Ok(())
    }

    pub async fn eac_json(
        &mut self,
        method: &str,
        path: &str,
        payload: Option<Value>,
    ) -> Result<Value, CoreError> {
        for attempt in 0..2usize {
            if self.token.is_none() {
                self.authenticate().await?;
            }
            let url = format!("{}{}", self.cfg.server_url.trim_end_matches('/'), path);
            let mut req = self
                .client
                .request(method, &url)
                .timeout(Duration::from_secs(EAC_DEFAULT_TIMEOUT_SECS));
            if let Some(p) = &payload {
                let s = serde_json::to_string(p).map_err(|e| CoreError::runtime(e.to_string()))?;
                req = req
                    .body(s)
                    .header("Content-Type", "text/plain;charset=utf-8");
            }
            if let Some(tok) = &self.token {
                req = req.header("Authorization", format!("Bearer {}", tok));
            }
            let response = req.send().map_err(|e| {
                CoreError::named(
                    http::exception_name(&e),
                    format!("AnyShare EAC request failed: {}", http::exception_chain(&e)),
                )
            })?;
            let status = response.status().as_u16();
            if (status == 401 || status == 403) && attempt == 0 {
                self.token = None;
                self.authenticate().await?;
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(CoreError::runtime(
                    "AnyShare EAC request returned a non-success status",
                ));
            }
            let text = response.text().map_err(|e| {
                CoreError::runtime(format!(
                    "AnyShare EAC request failed: {}",
                    http::exception_chain(&e)
                ))
            })?;
            let body: Value = serde_json::from_str(&text)
                .map_err(|_| CoreError::runtime("AnyShare EAC request returned invalid JSON"))?;
            if let Some(obj) = body.as_object() {
                if obj.get("issucceed") == Some(&Value::Bool(false)) {
                    return Err(CoreError::runtime("AnyShare EAC request was rejected"));
                }
                if let Some(data) = obj.get("data") {
                    if data.is_object() || data.is_array() {
                        return Ok(data.clone());
                    }
                }
                return Ok(body);
            }
            if body.is_array() {
                return Ok(body);
            }
            return Err(CoreError::runtime(
                "AnyShare EAC request returned an unexpected response",
            ));
        }
        Err(CoreError::runtime(
            "AnyShare EAC request remained unauthorized after one re-login",
        ))
    }

    pub async fn list_dir(&mut self, docid: &str) -> Result<Value, CoreError> {
        let value = if self.cfg.auth_mode == "web-oauth" {
            let mut result = None;
            for attempt in 0..2usize {
                let token = match self.token.clone() {
                    Some(token) => token,
                    None => {
                        self.authenticate().await?;
                        self.token.clone().unwrap_or_default()
                    }
                };
                match crate::web_oauth::api_json_with(
                    &self.cfg,
                    &self.client,
                    &token,
                    "POST",
                    "/api/efast/v1/dir/list",
                    Some(&json!({"docid": docid})),
                ) {
                    Ok(value) => {
                        result = Some(value);
                        break;
                    }
                    Err(error) if error.python_name() == "UnauthorizedError" && attempt == 0 => {
                        self.authenticate().await?;
                    }
                    Err(error) => return Err(error),
                }
            }
            result.ok_or_else(|| {
                CoreError::runtime("AnyShare web request remained unauthorized after one re-login")
            })?
        } else {
            self.eac_json(
                "POST",
                "/api/efshttp/v1/dir/list",
                Some(json!({"docid": docid})),
            )
            .await?
        };
        let obj = value
            .as_object()
            .ok_or_else(|| {
                CoreError::runtime("AnyShare directory listing had an unexpected response")
            })?
            .clone();
        let mut result = obj;
        result
            .entry("dirs".to_string())
            .or_insert_with(|| json!([]));
        result
            .entry("files".to_string())
            .or_insert_with(|| json!([]));
        if !result.get("dirs").unwrap().is_array() || !result.get("files").unwrap().is_array() {
            return Err(CoreError::runtime(
                "AnyShare directory listing had invalid entries",
            ));
        }
        Ok(Value::Object(result))
    }
}

pub async fn login(
    config_path: Option<&std::path::Path>,
    credential_source: Option<&str>,
    password_env: Option<&str>,
) -> Result<i32, CoreError> {
    let cfg = config::load_config(config_path)?;
    let password = resolve_password(&cfg, credential_source, password_env)?;
    let mut session = EacSession::new(cfg, password)?;
    session.authenticate().await?;
    println!("{}", json!({"authenticated": true}));
    Ok(0)
}

pub async fn login_test(
    config_path: Option<&std::path::Path>,
    credential_source: Option<&str>,
    password_env: Option<&str>,
) -> Result<i32, CoreError> {
    let cfg = config::load_config(config_path)?;
    let root_docid = cfg.remote_root_docid.clone().ok_or_else(|| {
        CoreError::value("remote root is not configured; use configure --remote-root-docid")
    })?;
    let password = resolve_password(&cfg, credential_source, password_env)?;
    let mut session = EacSession::new(cfg, password)?;
    session.authenticate().await?;
    let listing = session.list_dir(&root_docid).await?;
    let dirs = listing
        .get("dirs")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let files = listing
        .get("files")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    println!(
        "{}",
        json!({"authenticated": true, "root_docid": root_docid, "folder_count": dirs, "file_count": files})
    );
    Ok(0)
}
