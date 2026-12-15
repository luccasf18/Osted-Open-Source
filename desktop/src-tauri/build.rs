// Declares the app's own commands so each one needs an explicit permission in
// capabilities/default.json: the UI can call nothing that is not listed there.
fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "config", "register", "login", "resume", "logout", "api", "gateway_ticket", "open_external", "upload_avatar",
            "upload_attachment", "check_update", "install_update", "message_key_get", "message_key_set", "clock_skew", "notify",
        ]),
    ))
    .expect("failed to run tauri-build");
}
