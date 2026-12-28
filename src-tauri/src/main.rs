#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

struct BackendState {
    api_base: String,
    token: String,
}

#[tauri::command]
fn get_api_base(state: tauri::State<'_, BackendState>) -> (String, String) {
    (state.api_base.clone(), state.token.clone())
}

#[tauri::command]
fn open_releases() -> Result<(), String> {
    #[cfg(windows)]
    {
        let windows = std::env::var_os("SystemRoot").ok_or("Missing Windows directory")?;
        std::process::Command::new(std::path::PathBuf::from(windows).join("explorer.exe"))
            .arg("https://github.com/EchoRiver/keyDeck/releases")
            .spawn()
            .map_err(|err| err.to_string())?;
        Ok(())
    }
    #[cfg(not(windows))]
    Err("Only supported on Windows".into())
}

#[tauri::command]
async fn fetch_latest_release_checksums() -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const URL: &str = "https://github.com/EchoRiver/keyDeck/releases/latest/download/SHA256SUMS.txt";

        tokio::task::spawn_blocking(move || {
            let windows = std::env::var_os("SystemRoot").ok_or("Missing Windows directory")?;
            let sys32 = std::path::PathBuf::from(windows).join("System32");

            // Fast path: built-in Windows curl.exe
            if let Ok(out) = std::process::Command::new(sys32.join("curl.exe"))
                .args(["-fsSL", "--max-time", "8", URL])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                if out.status.success() {
                    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !text.is_empty() {
                        return Ok(text);
                    }
                }
            }

            // Fallback: PowerShell Invoke-WebRequest (honors Windows WinINET system proxy)
            let ps_script = format!(
                "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; \
                 $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 8 -Uri '{URL}'; \
                 [System.Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray())"
            );
            let out = std::process::Command::new(
                sys32.join("WindowsPowerShell").join("v1.0").join("powershell.exe"),
            )
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|err| err.to_string())?;

            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !text.is_empty() {
                    return Ok(text);
                }
            }
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        })
        .await
        .map_err(|err| err.to_string())?
    }
    #[cfg(not(windows))]
    Err("Only supported on Windows".into())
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
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .manage(BackendState {
            api_base, token,
        })
        .invoke_handler(tauri::generate_handler![
            get_api_base,
            open_releases,
            fetch_latest_release_checksums
        ])
        .run(tauri::generate_context!())
        .expect("error while running KeyDeck desktop application");
}
