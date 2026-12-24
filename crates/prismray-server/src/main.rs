// SPDX-License-Identifier: MPL-2.0

use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use prismray_core::auth::{MODE_ANDROID, MODE_DESKTOP, MODE_WEB};
use prismray_core::crypto::is_low_memory_host;
use prismray_core::embedded::{
    resolve_runtime_mode, start_embedded, EmbeddedOptions, StartOutcome,
};
use tokio::sync::oneshot;
use tracing::Level;

#[derive(Parser, Debug)]
#[command(name = "prismray-server", about = "PrismRay control-plane server")]
struct Cli {
    /// Path to configuration file
    #[arg(long, default_value = "settings.json")]
    config: PathBuf,

    /// Directory for runtime state, downloaded cores, and rule-sets
    #[arg(long = "data-dir")]
    data_dir: Option<PathBuf>,

    /// Serve the built Web frontend from this directory (headless mode)
    #[arg(long = "web-dir")]
    web_dir: Option<PathBuf>,

    /// Desktop-owned backend; shuts down when stdin closes
    #[arg(long)]
    desktop: bool,

    /// Runtime mode: web | desktop | android
    #[arg(long, default_value = MODE_WEB)]
    mode: String,

    /// Verify or salvage desktop database encryption and exit
    #[arg(long = "repair-db")]
    repair_db: bool,
}

fn stdin_is_pipe() -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        use std::os::unix::io::AsRawFd;
        let fd = std::io::stdin().as_raw_fd();
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } == 0 {
            let mode = st.st_mode & libc::S_IFMT;
            let _ = std::fs::FileType::is_fifo;
            return mode == libc::S_IFIFO;
        }
        false
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn main() -> ExitCode {
    let max_level = std::env::var("RUST_LOG")
        .ok()
        .and_then(|v| v.trim().parse::<Level>().ok())
        .unwrap_or(Level::INFO);
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(max_level)
        .init();

    let cli = Cli::parse();
    let mode = match resolve_runtime_mode(&cli.mode, cli.desktop) {
        Ok(m) => m,
        Err(e) => {
            tracing::error!(err = %e, "invalid startup mode");
            return ExitCode::FAILURE;
        }
    };

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.enable_all();
    if is_low_memory_host() {
        // Keep stack/thread memory minimal on 256-512 MiB OpenWrt routers.
        rt_builder.worker_threads(2);
    }
    let runtime = match rt_builder.build() {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(err = %e, "failed to create Tokio runtime");
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(async move {
        let opts = EmbeddedOptions {
            config_path: cli.config,
            data_dir: cli.data_dir,
            web_dir: cli.web_dir,
            mode: mode.clone(),
            repair_db: cli.repair_db,
            biometric_hmac_key: None,
            native_lib_dir: None,
            extra_core_search_dirs: Vec::new(),
            emit_stdout_ipc: mode == MODE_DESKTOP || mode == MODE_ANDROID,
            ..Default::default()
        };

        let mut handle = match start_embedded(opts).await {
            Ok(StartOutcome::Running(h)) => h,
            Ok(StartOutcome::Repaired { .. }) | Ok(StartOutcome::AlreadyRunning) => {
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                tracing::error!(err = %e, "PrismRay startup failed");
                return ExitCode::FAILURE;
            }
        };

        // Monitor stdin EOF for desktop/IPC ownership (matches Go main.go).
        let (stdin_tx, mut stdin_rx) = oneshot::channel::<()>();
        if cli.desktop || ((mode == MODE_DESKTOP || mode == MODE_ANDROID) && stdin_is_pipe()) {
            std::thread::spawn(move || {
                let mut stdin = std::io::stdin().lock();
                let mut buf = [0u8; 256];
                loop {
                    match stdin.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                let _ = stdin_tx.send(());
            });
        }

        let shutdown_signal = async {
            #[cfg(unix)]
            {
                let mut sigterm =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .expect("install SIGTERM handler");
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                    _ = &mut stdin_rx => {}
                }
            }
            #[cfg(not(unix))]
            {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = &mut stdin_rx => {}
                }
            }
        };

        let mut exit_code = ExitCode::SUCCESS;
        tokio::select! {
            _ = shutdown_signal => {
                tracing::info!("shutting down PrismRay backend");
            }
            res = handle.wait_server() => {
                if let Err(e) = res {
                    tracing::error!(err = %e, "HTTP control server exited unexpectedly");
                    exit_code = ExitCode::FAILURE;
                }
            }
        }

        handle.shutdown().await;
        exit_code
    })
}
