//! Security core of the Osted desktop client.
//!
//! - The device key (Ed25519) is created once and kept in the OS credential vault.
//! - Every API request carries a DPoP proof signed with it (RFC 9449), so a
//!   copied token is useless on another machine.
//! - The access token lives only in this process's memory; the refresh token
//!   only in the vault. Neither is ever handed to the web UI.
//! - Refresh is serialised behind a mutex so rotation never races.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not logged in")]
    LoggedOut,
    /// The password was right; the account also needs a code from the authenticator app.
    #[error("totp required")]
    TotpRequired,
    #[error("{0}")]
    Api(String),
    #[error("invalid request path")]
    BadPath,
    #[error("secret store: {0}")]
    Store(String),
    #[error("network: {0}")]
    Http(#[from] reqwest::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Where long-lived secrets are kept. The desktop app backs this with the OS
/// vault (Windows Credential Manager / macOS Keychain / Secret Service).
pub trait SecretStore: Send + Sync {
    fn get(&self, key: &str) -> std::result::Result<Option<String>, String>;
    fn set(&self, key: &str, value: &str) -> std::result::Result<(), String>;
    fn delete(&self, key: &str) -> std::result::Result<(), String>;
}

const KEY_DEVICE: &str = "device-key";
const KEY_REFRESH: &str = "refresh-token";
/// This session's key for end-to-end encrypted messages (made and used by the
/// UI's WebCrypto; kept here, in the OS vault, between runs).
const KEY_MESSAGES: &str = "message-key";

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Seconds since 1970 from an HTTP date ("Thu, 26 Nov 2026 22:03:00 GMT").
fn parse_http_date(s: &str) -> Option<u64> {
    let p: Vec<&str> = s.split_whitespace().collect();
    if p.len() != 6 || p[5] != "GMT" {
        return None;
    }
    let day: i64 = p[1].parse().ok()?;
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        .iter()
        .position(|m| *m == p[2])? as i64
        + 1;
    let year: i64 = p[3].parse().ok()?;
    let t: Vec<i64> = p[4].split(':').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    if t.len() != 3 {
        return None;
    }
    // Days from civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    u64::try_from(days * 86400 + t[0] * 3600 + t[1] * 60 + t[2]).ok()
}

fn b64u(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

// ---------------------------------------------------------------- device key / DPoP

pub struct DeviceKey {
    key: SigningKey,
    x: String,
}

impl DeviceKey {
    pub fn load_or_create(store: &dyn SecretStore) -> Result<Self> {
        if let Some(seed_b64) = store.get(KEY_DEVICE).map_err(Error::Store)? {
            let seed = Zeroizing::new(STANDARD.decode(seed_b64).map_err(|e| Error::Store(e.to_string()))?);
            let arr: [u8; 32] = seed.as_slice().try_into().map_err(|_| Error::Store("bad device key".into()))?;
            return Ok(Self::from_key(SigningKey::from_bytes(&arr)));
        }
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let seed = Zeroizing::new(STANDARD.encode(key.to_bytes()));
        store.set(KEY_DEVICE, &seed).map_err(Error::Store)?;
        Ok(Self::from_key(key))
    }

    pub fn from_key(key: SigningKey) -> Self {
        let x = b64u(key.verifying_key().as_bytes());
        Self { key, x }
    }

    /// RFC 7638 thumbprint, the same value the server binds tokens to.
    pub fn jkt(&self) -> String {
        let canon = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#, self.x);
        b64u(&Sha256::digest(canon.as_bytes()))
    }

    /// A fresh single-use proof for (method, url), bound to `access` when given.
    pub fn proof(&self, method: &str, url: &str, access: Option<&str>) -> String {
        self.proof_at(method, url, access, now())
    }

    /// Same, stamped with `iat` (the server's time, when this PC's clock is off).
    pub fn proof_at(&self, method: &str, url: &str, access: Option<&str>, iat: u64) -> String {
        let header = json!({"typ": "dpop+jwt", "alg": "EdDSA",
            "jwk": {"kty": "OKP", "crv": "Ed25519", "x": self.x}});
        let mut claims = json!({"htm": method, "htu": url, "iat": iat, "jti": uuid::Uuid::new_v4().to_string()});
        if let Some(at) = access {
            claims["ath"] = Value::String(b64u(&Sha256::digest(at.as_bytes())));
        }
        let signing_input = format!("{}.{}", b64u(header.to_string().as_bytes()), b64u(claims.to_string().as_bytes()));
        let sig = self.key.sign(signing_input.as_bytes());
        format!("{}.{}", signing_input, b64u(&sig.to_bytes()))
    }
}

// ---------------------------------------------------------------- request validation

/// The web UI may only reach API paths under /v1/, with a conservative character set.
pub fn validate_path(path: &str) -> Result<()> {
    let ok = path.starts_with("/v1/")
        && path.len() <= 512
        && !path.contains("..")
        && !path.contains("//")
        && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-_.@?=&%".contains(&b));
    if ok { Ok(()) } else { Err(Error::BadPath) }
}

pub fn validate_method(m: &str) -> Result<&'static str> {
    match m {
        "GET" => Ok("GET"),
        "POST" => Ok("POST"),
        "PUT" => Ok("PUT"),
        "PATCH" => Ok("PATCH"),
        "DELETE" => Ok("DELETE"),
        _ => Err(Error::BadPath),
    }
}

/// Only http(s) and mailto links may be opened outside the app.
pub fn validate_external_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    (lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("mailto:"))
        && !url.chars().any(|c| c.is_control() || c.is_whitespace())
        && url.len() <= 2048
}

// ---------------------------------------------------------------- session client

#[derive(Deserialize)]
struct TokenPair {
    access_token: String,
    refresh_token: String,
    user_id: String,
    session_id: String,
}

#[derive(Clone, Serialize, Debug, Default)]
pub struct Identity {
    pub user_id: String,
    pub session_id: String,
}

#[derive(Default)]
struct State {
    access: Option<Zeroizing<String>>,
    access_obtained: u64,
    identity: Option<Identity>,
}

pub struct Client {
    base: String,
    http: reqwest::Client,
    key: DeviceKey,
    store: Arc<dyn SecretStore>,
    state: Mutex<State>,
    access_ttl: u64,
    /// Server time minus this PC's time, in seconds. Proofs are stamped with the
    /// server's time, so a PC with a wrong clock (or the right time in the wrong
    /// time zone) can still sign in.
    skew: std::sync::atomic::AtomicI64,
}

#[derive(Serialize)]
pub struct Response {
    pub status: u16,
    pub body: Value,
}

impl Client {
    pub fn new(base: &str, store: Arc<dyn SecretStore>) -> Result<Self> {
        let key = DeviceKey::load_or_create(store.as_ref())?;
        let http = reqwest::Client::builder()
            .https_only(base.starts_with("https://"))
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("Osted/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { base: base.trim_end_matches('/').to_string(), http, key, store, state: Mutex::new(State::default()),
            access_ttl: 9 * 60, skew: Default::default() })
    }

    /// Server time minus this PC's time, in seconds (0 until a response showed otherwise).
    pub fn clock_skew(&self) -> i64 {
        self.skew.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn server_now(&self) -> u64 {
        let skew = self.skew.load(std::sync::atomic::Ordering::Relaxed);
        now().saturating_add_signed(skew)
    }

    fn proof(&self, method: &str, path: &str, access: Option<&str>) -> String {
        self.key.proof_at(method, &self.htu(path), access, self.server_now())
    }

    /// Learns the server's time from a response. True when it changed what we use
    /// (differences under 20 s are ignored: the server accepts those anyway).
    fn sync_clock(&self, r: &reqwest::Response) -> bool {
        let Some(server) = r.headers().get("date").and_then(|v| v.to_str().ok()).and_then(parse_http_date) else {
            return false;
        };
        let offset = server as i64 - now() as i64;
        let old = self.skew.load(std::sync::atomic::Ordering::Relaxed);
        if (offset - old).abs() < 20 {
            return false;
        }
        self.skew.store(offset, std::sync::atomic::Ordering::Relaxed);
        true
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    fn htu(&self, path: &str) -> String {
        let p = path.split('?').next().unwrap_or(path);
        self.url(p)
    }

    pub async fn identity(&self) -> Option<Identity> {
        self.state.lock().await.identity.clone()
    }

    pub async fn register(&self, username: &str, email: &str, password: &str) -> Result<()> {
        let path = "/v1/auth/register";
        let r = self.http.post(self.url(path))
            .json(&json!({"username": username, "email": email, "password": password, "password_v": 2}))
            .send().await?;
        if r.status().is_success() { Ok(()) } else { Err(api_error(r).await) }
    }

    /// `password` is the prehash made by the UI (desktop/src/password.ts), never the password itself.
    pub async fn login(&self, email: &str, password: &str, device: &str, totp: Option<&str>) -> Result<Identity> {
        let path = "/v1/auth/login";
        let mut body = json!({"email": email, "password": password, "password_v": 2, "device_name": device});
        if let Some(code) = totp {
            body["totp"] = json!(code);
        }
        let send = || {
            self.http.post(self.url(path))
                .header("DPoP", self.proof("POST", path, None))
                .json(&body)
                .send()
        };
        let mut r = send().await?;
        // Refused because this PC's clock is off: try once more with the server's time.
        if matches!(r.status().as_u16(), 400 | 401) && self.sync_clock(&r) {
            r = send().await?;
        }
        if !r.status().is_success() {
            return Err(api_error(r).await);
        }
        let pair: TokenPair = r.json().await?;
        let mut st = self.state.lock().await;
        self.accept(&mut st, pair)
    }

    fn accept(&self, st: &mut State, pair: TokenPair) -> Result<Identity> {
        self.store.set(KEY_REFRESH, &pair.refresh_token).map_err(Error::Store)?;
        let id = Identity { user_id: pair.user_id, session_id: pair.session_id };
        st.access = Some(Zeroizing::new(pair.access_token));
        st.access_obtained = now();
        st.identity = Some(id.clone());
        Ok(id)
    }

    /// Restores a session from the vault at startup.
    pub async fn resume(&self) -> Result<Identity> {
        let mut st = self.state.lock().await;
        self.do_refresh(&mut st).await
    }

    async fn do_refresh(&self, st: &mut State) -> Result<Identity> {
        let refresh = Zeroizing::new(self.store.get(KEY_REFRESH).map_err(Error::Store)?.ok_or(Error::LoggedOut)?);
        let path = "/v1/auth/refresh";
        let send = || {
            self.http.post(self.url(path))
                .header("DPoP", self.proof("POST", path, None))
                .json(&json!({"refresh_token": refresh.as_str()}))
                .send()
        };
        let mut r = send().await?;
        if matches!(r.status().as_u16(), 400 | 401) && self.sync_clock(&r) {
            r = send().await?;
        }
        if r.status().is_success() {
            let pair: TokenPair = r.json().await?;
            return self.accept(st, pair);
        }
        if r.status().as_u16() == 401 {
            self.clear(st);
            return Err(Error::LoggedOut);
        }
        Err(api_error(r).await)
    }

    fn clear(&self, st: &mut State) {
        *st = State::default();
        let _ = self.store.delete(KEY_REFRESH);
        let _ = self.store.delete(KEY_MESSAGES); // belongs to the session that just ended
    }

    /// The saved message key of this session, if any.
    pub fn message_key(&self) -> Result<Option<String>> {
        self.store.get(KEY_MESSAGES).map_err(Error::Store)
    }

    /// Saves the message key (a small JSON with base64 fields, made by the UI).
    pub fn set_message_key(&self, value: &str) -> Result<()> {
        let ok = !value.is_empty()
            && value.len() <= 1200 // Windows Credential Manager holds 2560 bytes (UTF-16)
            && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=-_:,{}\" ".contains(&b));
        if !ok {
            return Err(Error::Api("chave inválida".into()));
        }
        self.store.set(KEY_MESSAGES, value).map_err(Error::Store)
    }

    /// Current access token, refreshed first when close to expiry.
    async fn access(&self, force: bool) -> Result<Zeroizing<String>> {
        let mut st = self.state.lock().await;
        let fresh = st.access.is_some() && now().saturating_sub(st.access_obtained) < self.access_ttl;
        if force || !fresh {
            self.do_refresh(&mut st).await?;
        }
        st.access.clone().ok_or(Error::LoggedOut)
    }

    /// Authenticated API call on behalf of the UI. Retries once after a refresh on 401.
    pub async fn request(&self, method: &str, path: &str, body: Option<Value>) -> Result<Response> {
        validate_path(path)?;
        let method = validate_method(method)?;
        for attempt in 0..2 {
            let access = self.access(attempt == 1).await?;
            let mut req = self.http.request(method.parse().unwrap(), self.url(path))
                .header("Authorization", format!("DPoP {}", access.as_str()))
                .header("DPoP", self.proof(method, path, Some(access.as_str())));
            if let Some(b) = &body {
                req = req.json(b);
            }
            let r = req.send().await?;
            let status = r.status().as_u16();
            if matches!(status, 400 | 401) && self.sync_clock(&r) && attempt == 0 {
                continue; // clock corrected: same call again with the server's time
            }
            if status == 401 && attempt == 0 {
                continue;
            }
            if status == 401 {
                // The refresh just succeeded, so the session is alive: a second 401
                // is a passing hiccup (proof timing, a server restarting), not a
                // logout. Keep the saved session instead of throwing the user out.
                return Err(Error::Api("o servidor recusou o pedido agora; tente de novo".into()));
            }
            let text = r.text().await?;
            let body = if text.is_empty() { Value::Null } else { serde_json::from_str(&text).unwrap_or(Value::Null) };
            return Ok(Response { status, body });
        }
        Err(Error::LoggedOut)
    }

    /// Uploads raw bytes (e.g. an avatar image). The server validates and re-encodes them.
    /// Sends raw bytes (avatar or attachment). `max` is checked here too, so a
    /// huge file never even leaves the machine.
    pub async fn upload(&self, method: &str, path: &str, bytes: Vec<u8>, max: usize) -> Result<Response> {
        validate_path(path)?;
        let method = validate_method(method)?;
        if bytes.len() > max {
            return Err(Error::Api(format!("arquivo grande demais: até {} MB", max / (1024 * 1024))));
        }
        for attempt in 0..2 {
            let access = self.access(attempt == 1).await?;
            let r = self.http.request(method.parse().unwrap(), self.url(path))
                .header("Authorization", format!("DPoP {}", access.as_str()))
                .header("DPoP", self.proof(method, path, Some(access.as_str())))
                .header("Content-Type", "application/octet-stream")
                // Big files on slow connections take longer than normal calls.
                .timeout(Duration::from_secs(300))
                .body(bytes.clone())
                .send().await?;
            let status = r.status().as_u16();
            if matches!(status, 400 | 401) && self.sync_clock(&r) && attempt == 0 {
                continue; // clock corrected: same call again with the server's time
            }
            if status == 401 && attempt == 0 {
                continue;
            }
            if status == 401 {
                // The refresh just succeeded, so the session is alive: a second 401
                // is a passing hiccup (proof timing, a server restarting), not a
                // logout. Keep the saved session instead of throwing the user out.
                return Err(Error::Api("o servidor recusou o pedido agora; tente de novo".into()));
            }
            let text = r.text().await?;
            let body = if text.is_empty() { Value::Null } else { serde_json::from_str(&text).unwrap_or(Value::Null) };
            return Ok(Response { status, body });
        }
        Err(Error::LoggedOut)
    }

    pub async fn logout(&self) -> Result<()> {
        let _ = self.request("POST", "/v1/auth/logout", None).await;
        self.clear(&mut *self.state.lock().await);
        Ok(())
    }
}

async fn api_error(r: reqwest::Response) -> Error {
    let status = r.status();
    let body = r.json::<Value>().await.ok();
    match body.as_ref().and_then(|v| v.get("error")).and_then(|e| e.as_str()) {
        Some("totp_required") => return Error::TotpRequired,
        _ => {}
    }
    let msg = body
        .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(String::from))
        .unwrap_or_else(|| format!("erro {}", status.as_u16()));
    Error::Api(msg)
}
