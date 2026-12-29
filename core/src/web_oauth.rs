//! AnyShare web-oauth authentication and EFAST transport helpers.
//!
//! The flow mirrors the frozen Python oracle (`anyshare_sync_probe/web/client.py`)
//! and keeps every redirect on the configured origin (with the one allowed
//! pinned-IP alias rewrite for auth redirect routes).

use crate::config::UserConfig;
use crate::error::{CoreError, CoreResult};
use crate::http::{self, HttpClient, Response};
use base64::Engine as _;
use pkcs1::DecodeRsaPublicKey;
use rsa::RsaPublicKey;
use serde_json::{json, Value};
use spki::DecodePublicKey;
use std::collections::BTreeMap;
use std::time::Duration;
use url::Url;

const LOGIN_TIMEOUT_SECS: u64 = 60;
const API_TIMEOUT_SECS: u64 = 20;
const USER_AGENT: &str = "anyshare-sync-probe/0.2";

#[derive(Default)]
struct CookieJar {
    values: BTreeMap<String, String>,
}

impl CookieJar {
    fn absorb(&mut self, response: &Response) {
        for (name, value) in response.headers() {
            if !name.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let first = value.split(';').next().unwrap_or("");
            let Some((key, raw)) = first.split_once('=') else {
                continue;
            };
            let key = key.trim();
            if key.is_empty() {
                continue;
            }
            let mut val = raw.trim().to_string();
            if val.len() >= 2
                && ((val.starts_with('"') && val.ends_with('"'))
                    || (val.starts_with('\'') && val.ends_with('\'')))
            {
                val = val[1..val.len() - 1].to_string();
            }
            self.values.insert(key.to_string(), val);
        }
    }

    fn header(&self) -> Option<String> {
        if self.values.is_empty() {
            return None;
        }
        Some(
            self.values
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }
}

pub(crate) fn encrypt_password(cfg: &UserConfig, password: &str) -> CoreResult<String> {
    let pem = crate::auth::signin_public_key_pem(&cfg.auth_mode)?;
    let key = RsaPublicKey::from_pkcs1_pem(&pem)
        .or_else(|_| RsaPublicKey::from_public_key_pem(&pem))
        .map_err(|_| CoreError::runtime("the packaged AnyShare sign-in public key is invalid"))?;
    let encrypted = key
        .encrypt(
            &mut rsa::rand_core::OsRng,
            rsa::Pkcs1v15Encrypt,
            password.as_bytes(),
        )
        .map_err(|_| CoreError::runtime("the password could not be encrypted"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(encrypted))
}

fn runtime_error(message: impl Into<String>) -> CoreError {
    CoreError::runtime(message)
}

fn transport_error(prefix: &str, error: http::HttpError) -> CoreError {
    CoreError::named(
        http::exception_name(&error),
        format!("{prefix}: {}", http::exception_chain(&error)),
    )
}

fn origin_of(raw: &str) -> Option<(String, String, u16)> {
    let parsed = Url::parse(raw).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let default_port = if parsed.scheme().eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    Some((
        parsed.scheme().to_ascii_lowercase(),
        host,
        parsed.port().unwrap_or(default_port),
    ))
}

/// Resolve a redirect Location and enforce the same-origin (plus pinned alias)
/// policy used by the frozen reference client.
pub(crate) fn resolve_redirect(
    cfg: &UserConfig,
    base: &str,
    location: &str,
    method: &str,
) -> CoreResult<String> {
    let base_url = Url::parse(base).map_err(|_| runtime_error("invalid redirect base URL"))?;
    let mut target = base_url
        .join(location)
        .map_err(|_| runtime_error("invalid redirect URL"))?;
    let expected =
        origin_of(&cfg.server_url).ok_or_else(|| CoreError::value("server_url is invalid"))?;

    // Canonicalize only the configured pinned IP aliases (connect host or
    // certificate SAN origin) on GET redirects.
    let pinned_alias = if cfg.auth_mode == "web-oauth"
        && cfg.tls_pinned_leaf_certificate.is_some()
        && cfg.tls_pinned_leaf_sha256.is_some()
    {
        crate::http::cert_origin_host(cfg, &expected.1)
    } else {
        None
    };
    if cfg.auth_mode == "web-oauth"
        && method.eq_ignore_ascii_case("GET")
        && target.scheme() == "https"
        && cfg.tls_pinned_leaf_certificate.is_some()
        && cfg.tls_pinned_leaf_sha256.is_some()
    {
        if let Some(connect_host) = cfg.connect_to_host.as_deref() {
            if let Some(actual) = target.host_str() {
                let actual_ip = actual.to_ascii_lowercase();
                let connect_ip = connect_host.to_ascii_lowercase();
                let is_pinned_alias =
                    actual_ip == connect_ip || pinned_alias.as_deref() == Some(actual_ip.as_str());
                let same_alias = is_pinned_alias
                    && target.scheme() == expected.0
                    && target.port().unwrap_or(443) == expected.2
                    && target.username().is_empty()
                    && target.password().is_none()
                    && target.fragment().is_none();
                if same_alias
                    && (actual_ip != expected.1 || target.port().unwrap_or(443) != expected.2)
                {
                    let configured = Url::parse(&cfg.server_url)
                        .map_err(|_| CoreError::value("server_url is invalid"))?;
                    target
                        .set_host(configured.host_str())
                        .map_err(|_| runtime_error("invalid redirect URL"))?;
                    target
                        .set_port(configured.port())
                        .map_err(|_| runtime_error("invalid redirect URL"))?;
                    target
                        .set_scheme("https")
                        .map_err(|_| runtime_error("invalid redirect URL"))?;
                }
            }
        }
    }

    if origin_of(target.as_str()) != Some(expected) {
        return Err(runtime_error(
            "AnyShare web OAuth request must stay on the configured origin",
        ));
    }
    Ok(target.to_string())
}

fn require_redirect_status(response: &Response, allow_303: bool) -> CoreResult<String> {
    let status = response.status().as_u16();
    let allowed = status == 302 || (allow_303 && status == 303);
    if !allowed {
        return Err(runtime_error(format!(
            "AnyShare web OAuth expected a redirect but received HTTP {status}"
        )));
    }
    response
        .headers()
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("location"))
        .map(|(_, value)| value.clone())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| runtime_error("AnyShare web OAuth redirect omitted Location"))
}

fn send_with_cookies(
    client: &HttpClient,
    method: &str,
    url: &str,
    jar: &CookieJar,
    extra: &[(&str, String)],
    body: Option<Vec<u8>>,
) -> CoreResult<(Response, CookieJar)> {
    let mut request = client
        .request(method, url)
        .header("User-Agent", USER_AGENT)
        .timeout(Duration::from_secs(LOGIN_TIMEOUT_SECS));
    if let Some(cookie) = jar.header() {
        request = request.header("Cookie", cookie);
    }
    for (name, value) in extra {
        request = request.header(name, value);
    }
    if let Some(bytes) = body {
        request = request.body(bytes);
    }
    let response = request
        .send()
        .map_err(|error| transport_error("AnyShare web OAuth request failed", error))?;
    let mut updated = CookieJar {
        values: jar.values.clone(),
    };
    updated.absorb(&response);
    Ok((response, updated))
}

fn get_redirect(
    client: &HttpClient,
    cfg: &UserConfig,
    jar: &CookieJar,
    base: &str,
    raw_location: &str,
    label: &str,
) -> CoreResult<(String, CookieJar)> {
    let target = if raw_location.is_empty() {
        base.to_string()
    } else {
        resolve_redirect(cfg, base, raw_location, "GET")?
    };
    let _target_url = Url::parse(&target).map_err(|_| runtime_error("invalid redirect URL"))?;
    let (response, updated) = send_with_cookies(client, "GET", &target, jar, &[], None)?;
    let location = require_redirect_status(&response, false)
        .map_err(|_| runtime_error(format!("AnyShare web OAuth failed during {label}")))?;
    let next = resolve_redirect(cfg, &target, &location, "GET")?;
    Ok((next, updated))
}

fn read_body(response: Response, label: &str) -> CoreResult<String> {
    response
        .text()
        .map_err(|error| transport_error(&format!("AnyShare web OAuth {label} failed"), error))
}

fn parse_next_data(html: &str) -> CoreResult<Value> {
    let lower = html.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(relative) = lower[cursor..].find("<script") {
        let start = cursor + relative;
        let Some(tag_end_rel) = lower[start..].find('>') else {
            break;
        };
        let tag_end = start + tag_end_rel;
        let close_rel = lower[tag_end + 1..].find("</script>");
        let Some(close_rel) = close_rel else {
            break;
        };
        let close = tag_end + 1 + close_rel;
        let tag = &lower[start..tag_end + 1];
        if tag.contains("__next_data__") {
            let raw = html_unescape(&html[tag_end + 1..close]);
            return serde_json::from_str(&raw).map_err(|_| {
                runtime_error("AnyShare sign-in page returned invalid __NEXT_DATA__")
            });
        }
        cursor = close + "</script>".len();
    }
    Err(runtime_error(
        "AnyShare sign-in page omitted its __NEXT_DATA__ payload",
    ))
}

fn html_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        let Some(semi) = after.find(';') else {
            out.push_str(after);
            return out;
        };
        if semi > 12 {
            out.push('&');
            rest = &after[1..];
            continue;
        }
        let entity = &after[1..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" | "#39" => Some('\''),
            "nbsp" => Some('\u{a0}'),
            _ => {
                if let Some(hex) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse::<u32>().ok().and_then(char::from_u32)
                } else {
                    None
                }
            }
        };
        if let Some(ch) = decoded {
            out.push(ch);
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

/// Run the full web-oauth login flow and return the bearer access token.
pub(crate) fn authenticate_with(
    cfg: &UserConfig,
    password: &str,
    client: &HttpClient,
) -> CoreResult<String> {
    let base = cfg.server_url.trim_end_matches('/').to_string();
    let started =
        format!("{base}/anyshare/oauth2/login?lang=zh-cn&redirect=%2Fanyshare%2Fzh-cn%2Fhomepage");
    let jar = CookieJar::default();
    let (login_response, jar) = send_with_cookies(client, "GET", &started, &jar, &[], None)?;
    let login_location = require_redirect_status(&login_response, false)
        .map_err(|_| runtime_error("AnyShare web OAuth failed to start login"))?;
    let authorization_url = resolve_redirect(cfg, &started, &login_location, "GET")?;

    let (signin_url, jar) = get_redirect(
        client,
        cfg,
        &jar,
        &authorization_url,
        "",
        "authorization challenge",
    )?;
    let signin_url_parsed =
        Url::parse(&signin_url).map_err(|_| runtime_error("invalid sign-in URL"))?;
    let (signin_response, jar) = send_with_cookies(client, "GET", &signin_url, &jar, &[], None)?;
    if !signin_response.status().is_success() {
        return Err(runtime_error(
            "AnyShare web OAuth sign-in page returned a non-success status",
        ));
    }
    let html = read_body(signin_response, "sign-in page")?;
    let next_data = parse_next_data(&html)?;
    let props = next_data
        .get("props")
        .and_then(|v| v.get("pageProps"))
        .and_then(Value::as_object)
        .ok_or_else(|| runtime_error("AnyShare sign-in page omitted pageProps"))?;
    let challenge = props
        .get("challenge")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .or_else(|| {
            props
                .get("login_challenge")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
        })
        .ok_or_else(|| runtime_error("AnyShare sign-in page omitted challenge"))?
        .to_string();
    let csrf_token = props
        .get("csrftoken")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .or_else(|| {
            props
                .get("csrfToken")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
        })
        .ok_or_else(|| runtime_error("AnyShare sign-in page omitted csrftoken"))?
        .to_string();
    let device = props
        .get("device")
        .filter(|v| !v.is_null())
        .cloned()
        .unwrap_or_else(|| {
            json!({
                "name": "web",
                "description": "web",
                "client_type": "web",
                "udids": [],
            })
        });
    if signin_url_parsed.path().is_empty() {
        return Err(runtime_error("AnyShare sign-in URL omitted its path"));
    }
    let encrypted = encrypt_password(cfg, password)?;
    let payload = json!({
        "_csrf": csrf_token,
        "challenge": challenge,
        "account": cfg.username,
        "password": encrypted,
        "vcode": {"id": "", "content": ""},
        "dualfactorauthinfo": {"validcode": {"vcode": ""}, "OTP": {"OTP": ""}},
        "remember": true,
        "device": device,
    });
    let encoded = serde_json::to_string(&payload)
        .map_err(|_| runtime_error("the login request could not be encoded"))?;
    let submit_url = format!("{base}/oauth2/signin");
    let (submit_response, jar) = send_with_cookies(
        client,
        "POST",
        &submit_url,
        &jar,
        &[("Content-Type", "application/json".to_string())],
        Some(encoded.into_bytes()),
    )?;
    let status = submit_response.status().as_u16();
    if !(200..300).contains(&status) {
        let detail = match read_body(submit_response, "sign-in rejection") {
            Ok(body) => body,
            Err(error) => format!("body read failed: {error}"),
        };
        let sanitized: String = detail
            .chars()
            .filter(|c| !c.is_control())
            .take(240)
            .collect();
        if status == 401 || status == 403 {
            let message = if sanitized.trim().is_empty() {
                "ReedAnyshare credentials were rejected".to_string()
            } else {
                format!("ReedAnyshare credentials were rejected: {sanitized}")
            };
            return Err(CoreError::named("UnauthorizedError", message));
        }
        return Err(runtime_error(format!(
            "AnyShare web OAuth sign-in returned a non-success status HTTP {status}: {sanitized}"
        )));
    }
    let submit_text = read_body(submit_response, "sign-in submission")?;
    let submit_json: Value = serde_json::from_str(&submit_text)
        .map_err(|_| runtime_error("AnyShare web OAuth sign-in returned invalid JSON"))?;
    let redirect = submit_json
        .get("redirect")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| runtime_error("AnyShare web OAuth sign-in response omitted redirect"))?
        .to_string();

    let (consent_url, jar) = get_redirect(
        client,
        cfg,
        &jar,
        &signin_url,
        &redirect,
        "login verifier exchange",
    )?;
    let (consent_verifier_url, jar) =
        get_redirect(client, cfg, &jar, &consent_url, "", "OAuth consent")?;
    // Exchange the consent verifier URL for the authorization-code callback.
    let (code_response, jar) =
        send_with_cookies(client, "GET", &consent_verifier_url, &jar, &[], None)?;
    let callback_location = require_redirect_status(&code_response, true)
        .map_err(|_| runtime_error("AnyShare web OAuth failed during authorization code issue"))?;
    let callback_url = resolve_redirect(cfg, &consent_verifier_url, &callback_location, "GET")?;
    let (callback_response, jar) =
        send_with_cookies(client, "GET", &callback_url, &jar, &[], None)?;
    if !callback_response.status().is_success() {
        return Err(runtime_error(
            "AnyShare web OAuth callback returned a non-success status",
        ));
    }
    let token = jar
        .get("client.oauth2_token")
        .filter(|value| {
            !value.trim().is_empty()
                && value
                    .chars()
                    .all(|c| (c as u32) > 0x20 && (c as u32) != 0x7F)
        })
        .ok_or_else(|| runtime_error("AnyShare callback did not issue client.oauth2_token"))?
        .to_string();
    Ok(token)
}

/// Authenticate with a fresh client using the configured timeout policy.
pub fn authenticate(cfg: &UserConfig, password: &str) -> CoreResult<String> {
    let client = http::build_client(cfg, Duration::from_secs(LOGIN_TIMEOUT_SECS))?;
    authenticate_with(cfg, password, &client)
}

/// One JSON API call carrying the bearer token (no re-authentication).
pub(crate) fn api_json_with(
    cfg: &UserConfig,
    client: &HttpClient,
    token: &str,
    method: &str,
    path: &str,
    payload: Option<&Value>,
) -> CoreResult<Value> {
    let url = format!("{}{}", cfg.server_url.trim_end_matches('/'), path);
    let mut request = client
        .request(method, &url)
        .timeout(Duration::from_secs(API_TIMEOUT_SECS))
        .header("Authorization", format!("Bearer {token}"));
    if let Some(body) = payload {
        let encoded = serde_json::to_string(body).map_err(|e| runtime_error(e.to_string()))?;
        // The web adapter posts JSON; autolock keeps the reference
        // text/plain body shape.
        let content_type = if path.starts_with("/api/eacp/v1/autolock/") {
            "text/plain;charset=utf-8"
        } else {
            "application/json"
        };
        request = request.header("Content-Type", content_type).body(encoded);
    }
    let response = request
        .send()
        .map_err(|error| transport_error("AnyShare web request failed", error))?;
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(CoreError::named(
            if status == 401 || status == 403 {
                "UnauthorizedError"
            } else {
                "RuntimeError"
            },
            format!("AnyShare web request returned HTTP {status}"),
        ));
    }
    let text = response
        .text()
        .map_err(|error| transport_error("AnyShare web request failed", error))?;
    if text.trim().is_empty() {
        return Ok(json!({}));
    }
    let body: Value = serde_json::from_str(&text)
        .map_err(|_| runtime_error("AnyShare web request returned invalid JSON"))?;
    if let Some(obj) = body.as_object() {
        if obj.get("issucceed") == Some(&Value::Bool(false)) {
            return Err(runtime_error("AnyShare web request was rejected"));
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
    Err(runtime_error(
        "AnyShare web request returned an unexpected response",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_unescape_handles_named_and_numeric_entities() {
        assert_eq!(
            html_unescape("&quot;a&quot; &amp; &#39;b&#x27; &lt;c&gt;"),
            "\"a\" & 'b' <c>"
        );
    }

    #[test]
    fn parse_next_data_extracts_page_props() {
        let html = r#"<html><script id="__NEXT_DATA__" type="application/json">{"props":{"pageProps":{"challenge":"c","csrftoken":"t"}}}</script></html>"#;
        let parsed = parse_next_data(html).expect("next data");
        assert_eq!(parsed["props"]["pageProps"]["challenge"], "c");
    }

    #[test]
    fn redirect_policy_blocks_foreign_origins() {
        let cfg = UserConfig {
            server_url: "https://anyshare.example:8443".into(),
            username: "u".into(),
            local_root: "/tmp/root".into(),
            auth_mode: "web-oauth".into(),
            remote_root_docid: None,
            ca_bundle: None,
            tls_pinned_leaf_certificate: None,
            tls_pinned_leaf_sha256: None,
            connect_to_host: None,
            notice_accepted_version: 0,
            poll_interval_seconds: 30,
            max_file_mib: 64,
            version: 1,
            sync_mode: "direct".into(),
        };
        let ok = resolve_redirect(
            &cfg,
            "https://anyshare.example:8443/oauth2/signin",
            "/oauth2/consent?x=1",
            "GET",
        )
        .expect("same origin redirect");
        assert_eq!(ok, "https://anyshare.example:8443/oauth2/consent?x=1");
        assert!(resolve_redirect(
            &cfg,
            "https://anyshare.example:8443/oauth2/signin",
            "https://evil.example/consent",
            "GET",
        )
        .is_err());
    }

    #[test]
    fn redirect_policy_canonicalizes_pinned_cert_san_alias() {
        use rcgen::{CertificateParams, KeyPair, SanType};
        use std::net::{IpAddr, Ipv4Addr};

        let mut params = CertificateParams::default();
        params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
        let key_pair = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("leaf.pem");
        std::fs::write(&cert_path, cert.pem()).unwrap();

        let cfg = UserConfig {
            server_url: "https://203.0.113.10:43443".into(),
            username: "u".into(),
            local_root: "/tmp/root".into(),
            auth_mode: "web-oauth".into(),
            remote_root_docid: None,
            ca_bundle: None,
            tls_pinned_leaf_certificate: Some(cert_path.to_string_lossy().into_owned()),
            tls_pinned_leaf_sha256: Some("deadbeef".into()),
            connect_to_host: Some("203.0.113.10".into()),
            notice_accepted_version: 0,
            poll_interval_seconds: 30,
            max_file_mib: 64,
            version: 1,
            sync_mode: "direct".into(),
        };
        let ok = resolve_redirect(
            &cfg,
            "https://203.0.113.10:43443/oauth2/signin",
            "https://192.0.2.10:43443/oauth2/consent?x=1",
            "GET",
        )
        .expect("pinned certificate SAN alias redirect");
        assert_eq!(ok, "https://203.0.113.10:43443/oauth2/consent?x=1");
        assert!(resolve_redirect(
            &cfg,
            "https://203.0.113.10:43443/oauth2/signin",
            "https://198.51.100.12:43443/oauth2/consent",
            "GET",
        )
        .is_err());
    }
}
