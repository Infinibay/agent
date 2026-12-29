use anyhow::Result;
use infiniservice::hyperbus::{
    detect_pcie_hbus_device, HBUS_CAP_NET_PORT_HINT, HBUS_DEFAULT_VSOCK_PORT, HBUS_DEVICE_ID,
    HBUS_VENDOR_ID,
};
use infiniservice::{Config, InfiniService};
use log::{debug, error, info, warn};
use std::env;
use std::path::PathBuf;

#[cfg(target_os = "windows")]
use std::ffi::OsString;
#[cfg(target_os = "windows")]
use std::time::Duration;
#[cfg(target_os = "windows")]
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

#[cfg(target_os = "windows")]
static SERVICE_NAME: &str = "Infiniservice";

#[cfg(target_os = "windows")]
define_windows_service!(ffi_service_main, service_main);

fn apply_env_overrides(config: &mut Config) {
    if let Ok(path) = env::var("INFINISERVICE_HBUS_SHM_PATH") {
        if !path.is_empty() {
            config.hbus_shm_path = Some(PathBuf::from(&path));
            info!("HyperBus SHM path override from environment: {}", path);
        }
    }

    if let Ok(val) = env::var("INFINISERVICE_VSOCK_CID") {
        if let Ok(parsed) = val.parse::<u32>() {
            config.hbus_vsock_cid = parsed;
        }
    }

    if let Ok(val) = env::var("INFINISERVICE_VSOCK_PORT") {
        if let Ok(parsed) = val.parse::<u32>() {
            config.hbus_vsock_port = parsed;
        }
    }

    if let Ok(val) = env::var("INFINISERVICE_REQUIRE_TRANSPORT") {
        if let Ok(parsed) = val.parse::<bool>() {
            config.require_transport = parsed;
        }
    }

    if let Ok(val) = env::var("INFINISERVICE_PORT_HINT_ENABLED") {
        if val.parse::<bool>().unwrap_or(false) {
            config.port_hint_enabled = true;
            config.hbus_granted_caps |= HBUS_CAP_NET_PORT_HINT;
            info!("HyperBus Channel 6 (PORT_HINT) opt-in ENABLED via environment");
        }
    }

    if let Ok(val) = env::var("INFINISERVICE_PORT_HINT_UID") {
        if let Ok(parsed) = val.parse::<u32>() {
            config.port_hint_allowed_uid = parsed;
        }
    }

    if let Ok(val) = env::var("INFINISERVICE_KEEP_ALIVE_INTERVAL") {
        if let Ok(parsed) = val.parse::<u64>() {
            config.keep_alive_interval_secs = parsed;
        }
    }

    if let Ok(val) = env::var("INFINISERVICE_AGGRESSIVE_RETRY") {
        if val.parse::<bool>().unwrap_or(false) {
            config.apply_development_mode();
        }
    }

    config.validate_and_fix();
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();

    // One-shot interactive user-session window geometry helper (invoked by the Windows
    // Session 0 service via `CreateProcessAsUserW` or directly for diagnostics).
    if args.iter().any(|a| a == "--collect-window-geometry") {
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let snap = infiniservice::hyperbus::collect_window_geometry_snapshot(now_ns);
        println!("{}", serde_json::to_string(&snap)?);
        return Ok(());
    }

    #[cfg(target_os = "windows")]
    {
        if args.len() == 1 && !args.contains(&"--console".to_string()) {
            match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
                Ok(_) => return Ok(()),
                Err(e) => {
                    eprintln!("Failed to start as Windows service: {:?}", e);
                    eprintln!("Running in console mode instead. Use --help for options.");
                }
            }
        }
    }

    if args.contains(&"--version".to_string()) || args.contains(&"-v".to_string()) {
        println!(
            "infiniservice {} (HyperBus HBus v1.0)",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }

    if args.contains(&"--help".to_string()) || args.contains(&"-h".to_string()) {
        println!("InfiniService — Infinibay Guest Agent over HyperBus (HBus v1.0)");
        println!("Version: {}", env!("CARGO_PKG_VERSION"));
        println!("\nUsage: {} [OPTIONS]\n", args[0]);
        println!("Options:");
        println!("  --help, -h             Show this help message");
        println!("  --version, -v          Show version information");
        println!("  --console              Run in console mode (Windows only)");
        println!("  --debug                Enable debug logging");
        println!("  --diagnose, --diag     Diagnose HyperBus PCIe (0x4859:0x0300) & AF_VSOCK (4859)");
        println!("  --hbus-shm <path>      Explicit HyperBus SHM device/file path");
        println!("  --vsock-cid <cid>      Target AF_VSOCK host CID (default: 2)");
        println!(
            "  --vsock-port <port>    Target AF_VSOCK port (default: {})",
            HBUS_DEFAULT_VSOCK_PORT
        );
        println!("  --require-transport    Fail if neither PCIe SHM nor AF_VSOCK is available");
        println!("  --enable-port-hint     Opt-in to Channel 6 loopback PORT_HINT");
        println!("  --aggressive-retry     Shorter reconnect backoff for development");
        return Ok(());
    }

    let debug_mode = args.contains(&"--debug".to_string());
    let diagnose_mode =
        args.contains(&"--diagnose".to_string()) || args.contains(&"--diag".to_string());

    if debug_mode {
        env::set_var("RUST_LOG", "debug");
    } else if env::var("RUST_LOG").is_err() {
        env::set_var("RUST_LOG", "info");
    }
    env_logger::init();

    if diagnose_mode {
        println!("HyperBus (HBus v1.0) Transport Diagnostics");
        println!("==========================================");
        match detect_pcie_hbus_device() {
            Some(dev) => {
                println!(
                    "Mode 1 (PCIe SHM): FOUND {:04x}:{:04x} ({}) -> {:?}",
                    dev.vendor_id, dev.device_id, dev.bdf, dev.shm_path
                );
            }
            None => {
                println!(
                    "Mode 1 (PCIe SHM): NOT FOUND (PCIe {:04x}:{:04x} absent)",
                    HBUS_VENDOR_ID, HBUS_DEVICE_ID
                );
                println!(
                    "Mode 2 (AF_VSOCK): Will automatically fall back to binary AF_VSOCK port {}",
                    HBUS_DEFAULT_VSOCK_PORT
                );
            }
        }
        return Ok(());
    }

    let mut config = Config::load()?;
    apply_env_overrides(&mut config);
    apply_cli_args(&mut config, &args);
    config.validate_and_fix();

    debug!("HyperBus config: {:?}", config);

    let mut service = InfiniService::new(config, debug_mode);
    let shutdown_handle = service.shutdown_handle();
    spawn_shutdown_signal_handler(shutdown_handle);

    if let Err(e) = service.initialize().await {
        error!("InfiniService initialization failed: {}", e);
        return Err(e);
    }

    service.run().await
}

fn apply_cli_args(config: &mut Config, args: &[String]) {
    for i in 0..args.len() {
        if args[i] == "--hbus-shm" && i + 1 < args.len() {
            config.hbus_shm_path = Some(PathBuf::from(&args[i + 1]));
        } else if args[i] == "--vsock-cid" && i + 1 < args.len() {
            if let Ok(v) = args[i + 1].parse::<u32>() {
                config.hbus_vsock_cid = v;
            }
        } else if args[i] == "--vsock-port" && i + 1 < args.len() {
            if let Ok(v) = args[i + 1].parse::<u32>() {
                config.hbus_vsock_port = v;
            }
        } else if args[i] == "--require-transport" {
            config.require_transport = true;
        } else if args[i] == "--enable-port-hint" {
            config.port_hint_enabled = true;
            config.hbus_granted_caps |= HBUS_CAP_NET_PORT_HINT;
        } else if args[i] == "--aggressive-retry" {
            config.apply_development_mode();
        }
    }
}

fn spawn_shutdown_signal_handler(shutdown_handle: std::sync::Arc<std::sync::atomic::AtomicBool>) {
    tokio::spawn(async move {
        wait_for_shutdown_signal(shutdown_handle).await;
    });
}

async fn wait_for_shutdown_signal(shutdown_handle: std::sync::Arc<std::sync::atomic::AtomicBool>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    res = tokio::signal::ctrl_c() => {
                        if res.is_ok() {
                            warn!("Received SIGINT/Ctrl+C, requesting clean InfiniService shutdown");
                            shutdown_handle.store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                    _ = sigterm.recv() => {
                        warn!("Received SIGTERM, requesting clean InfiniService shutdown");
                        shutdown_handle.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                }
            }
            Err(e) => {
                warn!("Failed to install SIGTERM handler ({}), falling back to Ctrl+C only", e);
                if tokio::signal::ctrl_c().await.is_ok() {
                    warn!("Received Ctrl+C, requesting clean InfiniService shutdown");
                    shutdown_handle.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        if tokio::signal::ctrl_c().await.is_ok() {
            warn!("Received Ctrl+C, requesting clean InfiniService shutdown");
            shutdown_handle.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn linux_sigterm_triggers_clean_shutdown_flag() {
        let flag = Arc::new(AtomicBool::new(false));
        let flag_clone = Arc::clone(&flag);
        let handle = tokio::spawn(async move {
            wait_for_shutdown_signal(flag_clone).await;
        });

        // Give tokio time to register the SIGTERM handler before signaling self.
        tokio::time::sleep(Duration::from_millis(50)).await;
        unsafe {
            libc::kill(libc::getpid(), libc::SIGTERM);
        }

        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("SIGTERM handler should complete promptly")
            .unwrap();
        assert!(flag.load(Ordering::SeqCst), "SIGTERM must set shutdown flag");
    }

    #[test]
    fn cli_args_configure_transport_and_port_hint() {
        let mut cfg = Config::default();
        let args: Vec<String> = [
            "infiniservice",
            "--hbus-shm",
            "/dev/helios_shm0",
            "--vsock-cid",
            "3",
            "--vsock-port",
            "5000",
            "--require-transport",
            "--enable-port-hint",
            "--aggressive-retry",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        apply_cli_args(&mut cfg, &args);
        cfg.validate_and_fix();

        assert_eq!(cfg.hbus_shm_path, Some(PathBuf::from("/dev/helios_shm0")));
        assert_eq!(cfg.hbus_vsock_cid, 3);
        assert_eq!(cfg.hbus_vsock_port, 5000);
        assert!(cfg.require_transport);
        assert!(cfg.port_hint_enabled);
        assert_ne!(cfg.hbus_granted_caps & HBUS_CAP_NET_PORT_HINT, 0);
        assert_eq!(cfg.min_backoff_secs, 1);
        assert_eq!(cfg.max_backoff_secs, 10);
    }

    #[test]
    fn cli_args_ignore_invalid_numeric_flags_safely() {
        let mut cfg = Config::default();
        let orig_port = cfg.hbus_vsock_port;
        let args: Vec<String> = [
            "infiniservice",
            "--vsock-cid",
            "not-a-number",
            "--vsock-port",
            "bad",
            "--hbus-shm",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        apply_cli_args(&mut cfg, &args);
        assert_eq!(cfg.hbus_vsock_port, orig_port);
        assert!(cfg.hbus_shm_path.is_none());
    }
}

#[cfg(target_os = "windows")]
fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_windows_service() {
        error!("Windows service error: {}", e);
    }
}

#[cfg(target_os = "windows")]
fn run_windows_service() -> Result<()> {
    let mut config = Config::load()?;
    apply_env_overrides(&mut config);
    let mut service = InfiniService::new(config, false);
    let shutdown_handle = service.shutdown_handle();

    let status_handle = service_control_handler::register(SERVICE_NAME, move |control_event| {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                shutdown_handle.store(true, std::sync::atomic::Ordering::SeqCst);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    })?;

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let _ = service.initialize().await;
        let _ = service.run().await;
    });

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;
    Ok(())
}
