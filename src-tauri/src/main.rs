#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

struct BackendState {
    api_base: String,
    token: String,
}

#[tauri::command]
fn get_api_base(state: tauri::State<'_, BackendState>) -> (String, String) {
    (state.api_base.clone(), state.token.clone())
}

fn main() {
    keydeck::terminal::handle_askpass();
    let runtime = tokio::runtime::Runtime::new().expect("failed to create tokio runtime");
    let (api_base, token) = runtime
        .block_on(keydeck::start_embedded_server())
        .expect("failed to start embedded KeyDeck backend");

    // Keep tokio runtime alive for the lifetime of the desktop app.
    let _rt_guard = runtime;

    tauri::Builder::default()
        .manage(BackendState {
            api_base, token,
        })
        .invoke_handler(tauri::generate_handler![get_api_base])
        .run(tauri::generate_context!())
        .expect("error while running KeyDeck desktop application");
}
