#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod sidecar;

use sidecar::{SidecarConfig, SidecarHandle};
use std::env;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};

fn main() {
    let mut cfg = SidecarConfig::default();
    if let Ok(bin) = env::var("ANCALAGON_BIN") {
        if !bin.trim().is_empty() {
            cfg.ancalagon_bin = bin;
        }
    }
    cfg.bin_dir = env::var("ANCALAGON_BIN_DIR").ok();
    cfg.input_card = env::var("ANCALAGON_INPUT").ok();
    cfg.custom_path = env::var("ANCALAGON_CUSTOM").ok();

    let mut handle = SidecarHandle::spawn(&cfg).expect("failed to launch ancalagon ui sidecar");
    handle
        .wait_ready(Duration::from_secs(15))
        .expect("ancalagon ui sidecar did not become ready in time");

    let launch_url: tauri::Url = handle
        .launch_url()
        .parse()
        .expect("invalid sidecar bootstrap URL");
    let shared_sidecar = Arc::new(Mutex::new(Some(handle)));
    let cleanup_ref = Arc::clone(&shared_sidecar);

    let app = tauri::Builder::default()
        .setup(move |app| {
            let win = WebviewWindowBuilder::new(app, "main", WebviewUrl::External(launch_url))
                .title("Ancalagon Purple Workbench")
                .inner_size(1440.0, 900.0)
                .min_inner_size(1024.0, 680.0)
                .build()?;
            let _ = win.set_focus();
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error building Ancalagon Desktop Tauri application");

    app.run(move |_app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            if let Ok(mut guard) = cleanup_ref.lock() {
                let _ = guard.take();
            }
        }
    });
}
