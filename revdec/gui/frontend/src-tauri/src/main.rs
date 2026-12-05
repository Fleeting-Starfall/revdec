#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Mutex;
use std::thread;
use std::time::Duration;
use tauri::Manager;

struct Sidecar(Mutex<Option<std::process::Child>>);

fn data_dir() -> std::path::PathBuf {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").unwrap_or_default();
        std::path::PathBuf::from(home).join("Library/Application Support/revdec")
    }
    #[cfg(target_os = "windows")]
    {
        let appdata = std::env::var("APPDATA").unwrap_or_default();
        std::path::PathBuf::from(appdata).join("revdec")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let home = std::env::var("HOME").unwrap_or_default();
        std::path::PathBuf::from(home).join(".revdec")
    }
}

fn wait_port(port: u16) -> bool {
    for _ in 0..200 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(150));
    }
    false
}

fn main() {
    let port: u16 = 18765;
    tauri::Builder::default()
        .manage(Sidecar(Mutex::new(None)))
        .setup(move |app| {
            let resources = app
                .path()
                .resource_dir()
                .unwrap_or_else(|_| std::path::PathBuf::from("."));
            let (server_name, cli_name) = if cfg!(target_os = "windows") {
                ("revdec-server.exe", "revdec-cli.exe")
            } else {
                ("revdec-server", "revdec-cli")
            };
            let server_exe = resources.join("sidecar").join("revdec-server").join(server_name);
            let cli_exe = resources.join("sidecar").join("revdec-cli").join(cli_name);
            let tools_dir = resources.join("tools");
            let workspace = data_dir();
            let _ = std::fs::create_dir_all(&workspace);
            let cli_json = format!(
                "[\"{}\"]",
                cli_exe.to_string_lossy().replace('\\', "\\\\")
            );
            let child = std::process::Command::new(&server_exe)
                .env("REVDEC_GUI_PORT", port.to_string())
                .env("REVDEC_WORKSPACE", workspace.to_string_lossy().to_string())
                .env("REVDEC_CLI_CMD", cli_json)
                .env("REVDEC_TOOLS_DIR", tools_dir.to_string_lossy().to_string())
                .spawn()
                .ok();
            *app.state::<Sidecar>().0.lock().unwrap() = child;

            if wait_port(port) {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.navigate(format!("http://127.0.0.1:{port}/").parse().unwrap());
                }
            } else if let Some(win) = app.get_webview_window("main") {
                let _ = win.navigate(
                    "data:text/html;charset=utf-8,<body style='background:%2340434a;color:%23fff;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh'><h2>分析引擎启动失败，请检查是否被安全软件拦截</h2></body>"
                        .parse()
                        .unwrap(),
                );
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if matches!(event, tauri::WindowEvent::Destroyed) {
                if let Some(state) = window.app_handle().try_state::<Sidecar>() {
                    if let Some(mut child) = state.0.lock().unwrap().take() {
                        let _ = child.kill();
                    }
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("revdec desktop failed to start");
}
