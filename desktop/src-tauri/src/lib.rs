//! Tauri shell. Thin on purpose: all security logic lives in `osted-core`.
//!
//! - The web UI never holds tokens; it asks these commands to act for it.
//! - Secrets live in the OS vault (Windows Credential Manager / macOS Keychain / Secret Service).
//! - The window can only show the bundled app; any other navigation is blocked.
//! - External links open in the system browser only after scheme validation.

use std::sync::Arc;

use osted_core::{validate_external_url, Client, Error, Identity, Response, SecretStore};
use serde::Serialize;
use tauri::webview::{PermissionKind, PermissionResponse};
use tauri::{Manager, State, Url, WebviewUrl, WebviewWindowBuilder};

/// WebKitGTK (Linux) ships with WebRTC and microphone capture switched off;
/// without this, calls cannot start on Linux.
#[cfg(target_os = "linux")]
fn enable_linux_media(window: &tauri::WebviewWindow) -> tauri::Result<()> {
    window.with_webview(|wv| {
        use webkit2gtk::{SettingsExt, WebViewExt};
        if let Some(settings) = wv.inner().settings() {
            settings.set_enable_webrtc(true);
            settings.set_enable_media_stream(true);
            settings.set_enable_mediasource(true);
            settings.set_media_playback_requires_user_gesture(false);
        }
    })
}
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_opener::OpenerExt;
use tauri_plugin_updater::UpdaterExt;

const SERVICE: &str = "app.osted.desktop";

// Endpoints are fixed at build time; the UI cannot point the client anywhere else.
const API_URL: &str = match option_env!("OSTED_API_URL") {
    Some(v) => v,
    None => "http://localhost:8080",
};
// WebView2 (Windows) flags. The first two keep Tauri's defaults (a custom list
// replaces them). The last one lets WebRTC use the GPU's H.265 encoder and
// decoder, which Edge ships switched off; when the build or GPU lacks H.265
// the app simply never offers it and falls back to the next codec.
const WEBVIEW_ARGS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection \
--autoplay-policy=no-user-gesture-required \
--enable-features=WebRtcAllowH265Send,WebRtcAllowH265Receive,PlatformHEVCEncoderSupport";

const GATEWAY_URL: &str = match option_env!("OSTED_GATEWAY_URL") {
    Some(v) => v,
    None => "ws://localhost:8081/ws",
};

// Updates: where to look for a new version and the public half of the key that
// signs every release. Both are fixed at build time. Without them (local
// builds) the app simply never offers updates. An update whose signature does
// not match this key is refused, even if the download site is compromised.
const UPDATES_URL: Option<&str> = option_env!("OSTED_UPDATES_URL");
const UPDATER_PUBKEY: Option<&str> = option_env!("OSTED_UPDATER_PUBKEY");

struct KeyringStore;

impl SecretStore for KeyringStore {
    fn get(&self, key: &str) -> Result<Option<String>, String> {
        let e = keyring::Entry::new(SERVICE, key).map_err(|e| e.to_string())?;
        match e.get_password() {
            Ok(v) => Ok(Some(v)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
    fn set(&self, key: &str, value: &str) -> Result<(), String> {
        keyring::Entry::new(SERVICE, key).and_then(|e| e.set_password(value)).map_err(|e| e.to_string())
    }
    fn delete(&self, key: &str) -> Result<(), String> {
        match keyring::Entry::new(SERVICE, key).and_then(|e| e.delete_credential()) {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

struct AppState {
    /// Err when the system secret store is unavailable (message shown to the user).
    client: Result<Client, String>,
    /// The update found by check_update, waiting for the user to press "Atualizar".
    update: tokio::sync::Mutex<Option<tauri_plugin_updater::Update>>,
}

#[derive(Serialize)]
struct UpdateInfo {
    version: String,
    notes: Option<String>,
}

fn updater(app: &tauri::AppHandle) -> Result<Option<tauri_plugin_updater::Updater>, String> {
    let (Some(url), Some(key)) = (UPDATES_URL, UPDATER_PUBKEY) else {
        return Ok(None);
    };
    let url = Url::parse(url).map_err(|e| e.to_string())?;
    app.updater_builder()
        .pubkey(key)
        .endpoints(vec![url])
        .map_err(|e| e.to_string())?
        .build()
        .map(Some)
        .map_err(|e| e.to_string())
}

/// Is there a newer version? Returns it, or nothing.
#[tauri::command]
async fn check_update(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<Option<UpdateInfo>, String> {
    let Some(updater) = updater(&app)? else {
        return Ok(None);
    };
    let found = updater.check().await.map_err(|e| e.to_string())?;
    let info = found.as_ref().map(|u| UpdateInfo { version: u.version.clone(), notes: u.body.clone() });
    *state.update.lock().await = found;
    Ok(info)
}

/// Download, check the signature, install and reopen the app.
#[tauri::command]
async fn install_update(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let Some(update) = state.update.lock().await.take() else {
        return Err("Nenhuma atualização encontrada. Feche e abra o Osted de novo.".into());
    };
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(|e| format!("Não consegui atualizar: {e}"))?;
    // On Windows the installer has already closed the app; elsewhere, reopen it.
    app.restart();
}

impl AppState {
    fn client(&self) -> Result<&Client, String> {
        self.client.as_ref().map_err(Clone::clone)
    }
}

fn err(e: Error) -> String {
    e.to_string()
}

#[derive(Serialize)]
struct Config {
    gateway_url: &'static str,
    api_url: &'static str,
    version: String,
}

#[tauri::command]
fn config(app: tauri::AppHandle) -> Config {
    Config { gateway_url: GATEWAY_URL, api_url: API_URL, version: app.package_info().version.to_string() }
}

/// The UI sends the chosen image as base64; Rust uploads it with the session's
/// DPoP-bound token. The server re-encodes it, so nothing here trusts the file.
#[tauri::command]
async fn upload_avatar(state: State<'_, AppState>, data: String) -> Result<Response, String> {
    use base64::Engine;
    if data.len() > 7 * 1024 * 1024 {
        return Err("a imagem pode ter no máximo 5 MB".into());
    }
    let bytes = base64::engine::general_purpose::STANDARD.decode(data).map_err(|_| "imagem inválida".to_string())?;
    state.client()?.upload("PUT", "/v1/users/@me/avatar", bytes, 5 * 1024 * 1024).await.map_err(err)
}

/// Chat attachment. The UI sends the file as raw bytes (no base64) with two
/// headers: the channel id and the percent-encoded file name. The server
/// decides what the file really is; nothing here trusts the name.
#[tauri::command]
async fn upload_attachment(state: State<'_, AppState>, request: tauri::ipc::Request<'_>) -> Result<Response, String> {
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else {
        return Err("arquivo inválido".into());
    };
    let header = |k: &str| request.headers().get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let channel = header("x-channel");
    let name = header("x-name");
    let channel_ok = channel.len() == 36 && channel.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    let name_ok = name.len() <= 300 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.%".contains(&b));
    if !channel_ok || !name_ok {
        return Err("arquivo inválido".into());
    }
    let path = format!("/v1/channels/{channel}/attachments?name={name}");
    state.client()?.upload("POST", &path, bytes.clone(), 50 * 1024 * 1024).await.map_err(err)
}

/// Seconds to add to this PC's clock to get the server's (messages sign the send time with it).
#[tauri::command]
fn clock_skew(state: State<'_, AppState>) -> Result<i64, String> {
    Ok(state.client()?.clock_skew())
}

#[tauri::command]
fn message_key_get(state: State<'_, AppState>) -> Result<Option<String>, String> {
    state.client()?.message_key().map_err(err)
}

#[tauri::command]
fn message_key_set(state: State<'_, AppState>, value: String) -> Result<(), String> {
    state.client()?.set_message_key(&value).map_err(err)
}

#[tauri::command]
async fn register(state: State<'_, AppState>, username: String, email: String, password: String) -> Result<(), String> {
    state.client()?.register(&username, &email, &password).await.map_err(err)
}

#[tauri::command]
async fn login(state: State<'_, AppState>, email: String, password: String, totp: Option<String>) -> Result<Identity, String> {
    let device = format!("Osted Desktop ({})", std::env::consts::OS);
    let totp = totp.filter(|c| !c.trim().is_empty() && c.len() <= 32);
    state.client()?.login(&email, &password, &device, totp.as_deref()).await.map_err(err)
}

#[tauri::command]
async fn resume(state: State<'_, AppState>) -> Result<Identity, String> {
    state.client()?.resume().await.map_err(err)
}

#[tauri::command]
async fn logout(state: State<'_, AppState>) -> Result<(), String> {
    state.client()?.logout().await.map_err(err)
}

#[tauri::command]
async fn api(state: State<'_, AppState>, method: String, path: String, body: Option<serde_json::Value>) -> Result<Response, String> {
    state.client()?.request(&method, &path, body).await.map_err(err)
}

#[tauri::command]
async fn gateway_ticket(state: State<'_, AppState>) -> Result<String, String> {
    let r = state.client()?.request("POST", "/v1/gateway/ticket", None).await.map_err(err)?;
    r.body.get("ticket").and_then(|t| t.as_str()).map(String::from).ok_or_else(|| "ticket indisponível".into())
}

/// A Windows notification (and a flashing taskbar button) when someone mentions you.
/// Text is cut short here too, whatever the UI sends.
#[tauri::command]
fn notify(app: tauri::AppHandle, title: String, body: String) -> Result<(), String> {
    let title: String = title.chars().filter(|c| !c.is_control()).take(80).collect();
    let body: String = body.chars().filter(|c| !c.is_control() || *c == '\n').take(200).collect();
    if let Some(w) = app.get_webview_window("main") {
        if !w.is_focused().unwrap_or(false) {
            let _ = w.request_user_attention(Some(tauri::UserAttentionType::Informational));
        }
    }
    app.notification().builder().title(title).body(body).show().map_err(|e| e.to_string())
}

#[tauri::command]
fn open_external(app: tauri::AppHandle, url: String) -> Result<(), String> {
    if !validate_external_url(&url) {
        return Err("link bloqueado".into());
    }
    app.opener().open_url(url, None::<&str>).map_err(|e| e.to_string())
}

/// Only the bundled UI (or the dev server in debug builds) may load in the window.
fn is_app_url(url: &Url) -> bool {
    match (url.scheme(), url.host_str()) {
        ("tauri", Some("localhost")) => true,
        ("http" | "https", Some("tauri.localhost")) => true,
        ("http", Some("localhost")) if cfg!(debug_assertions) && url.port() == Some(1420) => true,
        _ => false,
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let store: Arc<dyn SecretStore> = Arc::new(KeyringStore);
            // Without the system's secret store the app still opens, and every
            // action explains what is missing instead of the app vanishing.
            let client = Client::new(API_URL, store).map_err(|e| {
                if cfg!(target_os = "linux") {
                    format!(
                        "Não encontrei o cofre de senhas do sistema, onde o Osted guarda seu login com segurança. \
                         Instale e ative o gnome-keyring (ou o KWallet, no KDE) e abra o Osted de novo. Detalhe: {e}"
                    )
                } else {
                    format!("Não consegui acessar o cofre de senhas do sistema. Detalhe: {e}")
                }
            });
            app.manage(AppState { client, update: Default::default() });
            let window = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title("Osted")
                .inner_size(1200.0, 780.0)
                .min_inner_size(900.0, 600.0)
                // The app draws its own title bar (src/titlebar.tsx); the shadow keeps
                // Windows 11's rounded corners, border and resize edges.
                .decorations(false)
                .shadow(true)
                .additional_browser_args(WEBVIEW_ARGS)
                .on_navigation(is_app_url)
                // Only what a call needs: the microphone, the camera, the screen
                // picker and sound playing on its own. Location, clipboard reading,
                // notifications and everything else are refused outright.
                .on_permission_request(|_, kind| match kind {
                    PermissionKind::Microphone
                    | PermissionKind::Camera
                    | PermissionKind::DisplayCapture
                    | PermissionKind::Autoplay => {
                        PermissionResponse::Allow
                    }
                    _ => PermissionResponse::Deny,
                })
                .build()?;
            #[cfg(target_os = "linux")]
            enable_linux_media(&window)?;
            #[cfg(not(target_os = "linux"))]
            let _ = window;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![config, register, login, resume, logout, api, gateway_ticket, open_external, upload_avatar, upload_attachment, check_update, install_update, message_key_get, message_key_set, clock_skew, notify])
        .run(tauri::generate_context!())
        .expect("error while running Osted");
}
