//! InfiniService main loop & HyperBus v1.0 channel dispatcher
//!
//! Dispatches all 8 HyperBus channels (`CONTROL`, `SECRET_BROKER`, `CAP_MOUNT`, `CLIPBOARD`,
//! `COMPUTER_USE`, `SYS_EXEC`, `PORT_HINT`, `INTROSPECTION`), publishes live telemetry to
//! Plane 1 (4 KiB seqlock TelemetryPage), and handles `vm.fork()` / Hitless VMM Live-Upgrade
//! epoch bumps without hanging.

use crate::collector::{DataCollector, SystemInfo};
use crate::commands::executor::CommandExecutor;
use crate::commands::{
    CommandResponse, IncomingMessage, PendingScriptsResponse, ScriptCompletionMessage,
    UnsafeCommandRequest,
};
use crate::communication::HyperBusCommunicator;
use crate::config::Config;
use crate::hyperbus::*;
use anyhow::{anyhow, Result};
use log::{debug, error, info, warn};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::select;
use tokio::sync::mpsc;
use tokio::time;

/// Outbound messages produced by concurrently spawned command / script / telemetry tasks
/// and flushed immediately by the main HyperBus I/O loop without head-of-line blocking.
enum AsyncOutbound {
    CommandResponse {
        req_id: u64,
        resp: CommandResponse,
    },
    RawFrames(Vec<HBusRpcFrame>),
    ScriptCompletion {
        req_id: u64,
        completion: ScriptCompletionMessage,
    },
    Error {
        req_id: u64,
        channel_id: u16,
        opcode: u16,
        msg: String,
    },
    Telemetry(SystemInfo),
    WindowGeometry {
        snapshot: WindowGeometrySnapshot,
        force: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Connected(TransportMode),
    Disconnected,
    Retrying(u64),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuiesceFreezePayload {
    #[serde(default)]
    freeze_id: Option<u64>,
    timeout_ms: u64,
    #[serde(default)]
    mount_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuiesceThawPayload {
    #[serde(default)]
    freeze_id: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuiesceAckPayload {
    freeze_id: u64,
    state_code: u32,
    freeze_duration_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PortHintRegisterPayload {
    bind_addr: String,
    port: u16,
    uid: u32,
    label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CapUpdatePayload {
    granted_caps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EpochSyncPayload {
    new_session_epoch: u64,
}

fn wall_time_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

pub struct InfiniService {
    config: Config,
    collector: DataCollector,
    comm: HyperBusCommunicator,
    command_executor: Arc<CommandExecutor>,
    debug_mode: bool,
    connection_state: ConnectionState,
    backoff_secs: u64,
    shutdown_requested: Arc<AtomicBool>,
}

impl InfiniService {
    pub fn new(config: Config, debug_mode: bool) -> Self {
        let vm_id = std::env::var("INFINIBAY_VM_ID")
            .unwrap_or_else(|_| hostname::get().map(|h| h.to_string_lossy().to_string()).unwrap_or_else(|_| "unknown-vm".to_string()));

        let port_hints = if config.port_hint_enabled {
            PortHintRegistry::opt_in(
                config.port_hint_min_port,
                config.port_hint_max_port,
                config.port_hint_allowed_uid,
            )
        } else {
            PortHintRegistry::disabled()
        };

        let transport_cfg = config.to_transport_config();
        let comm = HyperBusCommunicator::new(vm_id, transport_cfg, port_hints);
        let collector = DataCollector::new().expect("DataCollector should initialize");
        let command_executor = Arc::new(CommandExecutor::new().expect("CommandExecutor should initialize"));

        Self {
            backoff_secs: config.min_backoff_secs,
            config,
            collector,
            comm,
            command_executor,
            debug_mode,
            connection_state: ConnectionState::Disconnected,
            shutdown_requested: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Expose communicator for integration testing (e.g., attaching a `memfd` or `AF_VSOCK` transport).
    pub fn communicator_mut(&mut self) -> &mut HyperBusCommunicator {
        &mut self.comm
    }

    pub fn connection_state(&self) -> &ConnectionState {
        &self.connection_state
    }

    pub fn shutdown_handle(&self) -> Arc<AtomicBool> {
        self.shutdown_requested.clone()
    }

    pub fn request_shutdown(&self) {
        self.shutdown_requested.store(true, Ordering::SeqCst);
    }

    /// Initialize HyperBus transport (Mode 1 PCIe 0x4859:0x0300 SHM -> automatic Mode 2 AF_VSOCK 4859 fallback).
    pub async fn initialize(&mut self) -> Result<()> {
        info!("Initializing InfiniService (HyperBus HBus v1.0)...");
        if !crate::auth::is_authentication_configured() {
            warn!(
                "INFINISERVICE_SHARED_SECRET is not configured — inbound SYS_EXEC commands will be rejected (fail-closed)"
            );
        }

        if self.comm.is_connected() {
            let mode = self.comm.transport_mode().unwrap();
            self.connection_state = ConnectionState::Connected(mode);
            let _ = self.comm.send_handshake();
            return Ok(());
        }

        match self.comm.connect() {
            Ok(mode) => {
                info!("HyperBus connected in mode: {}", mode);
                self.connection_state = ConnectionState::Connected(mode);
                if let Err(e) = self.comm.send_handshake() {
                    warn!("Failed to send HyperBus CTRL_OP_HELLO handshake: {}", e);
                }
                Ok(())
            }
            Err(e) => {
                if self.config.require_transport {
                    return Err(anyhow!(
                        "HyperBus transport (PCIe 0x4859:0x0300 SHM or AF_VSOCK port {}) is required but unavailable: {}",
                        self.config.hbus_vsock_port,
                        e
                    ));
                }
                warn!(
                    "HyperBus transport unavailable at startup ({}); continuing with backoff ({}s..{}s)",
                    e, self.config.min_backoff_secs, self.config.max_backoff_secs
                );
                self.connection_state = ConnectionState::Disconnected;
                Ok(())
            }
        }
    }

    /// Spawn a dedicated OS thread for `DataCollector` so heavy synchronous WMI/sysinfo/Defender
    /// queries (which are COM thread-affine on Windows and can take 5-25s) NEVER block the
    /// Tokio async runtime, HyperBus RPC dispatch, or interactive console commands.
    fn spawn_telemetry_worker(
        shutdown: Arc<AtomicBool>,
        out_tx: mpsc::Sender<AsyncOutbound>,
    ) -> std::sync::mpsc::SyncSender<()> {
        let (req_tx, req_rx) = std::sync::mpsc::sync_channel::<()>(1);
        std::thread::Builder::new()
            .name("infiniservice-telemetry".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        error!("Failed to build telemetry worker runtime: {}", e);
                        return;
                    }
                };
                let mut collector = match DataCollector::new() {
                    Ok(c) => c,
                    Err(e) => {
                        error!("Failed to initialize worker DataCollector: {}", e);
                        return;
                    }
                };
                while !shutdown.load(Ordering::Relaxed) {
                    match req_rx.recv_timeout(Duration::from_secs(1)) {
                        Ok(()) => {
                            if shutdown.load(Ordering::Relaxed) {
                                break;
                            }
                            match rt.block_on(collector.collect()) {
                                Ok(sys_info) => {
                                    let _ = out_tx.blocking_send(AsyncOutbound::Telemetry(sys_info));
                                }
                                Err(e) => error!("Telemetry collection error: {}", e),
                            }
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .expect("failed to spawn telemetry worker thread");
        req_tx
    }

    /// Main event loop:
    /// - Runs non-blocking concurrent RPC dispatch (`tokio::spawn`) so heavy health checks
    ///   (`APPLICATION_INVENTORY`, `DISK_SPACE`) and WMI telemetry NEVER head-of-line-block
    ///   interactive console commands (`whoami`, `dir`), heartbeats, or window geometry.
    /// - Publishes Plane 1 seqlock TelemetryPage (fast path, 0 VM-exits in SHM mode)
    /// - Drains Plane 2 binary RPC frames (or `AF_VSOCK` fallback stream) at 5ms cadence
    /// - Detects `vm.fork()` / Hitless VMM Live-Upgrade via `session_epoch` & ACPI VMGENID
    /// - Handles quiesce timeout fail-safe and heartbeats
    pub async fn run(&mut self) -> Result<()> {
        info!(
            "Starting InfiniService HyperBus loop (metrics={}s, telemetry_page={}ms, vsock_port={}, concurrent_rpc=true)",
            self.config.collection_interval,
            self.config.telemetry_page_interval_ms,
            self.config.hbus_vsock_port
        );

        let shutdown_flag = self.shutdown_requested.clone();
        let (out_tx, mut out_rx) = mpsc::channel::<AsyncOutbound>(256);
        let telemetry_req_tx = Self::spawn_telemetry_worker(shutdown_flag.clone(), out_tx.clone());

        // Stagger heavy system metrics by 2s so fast window_geometry + app icons publish
        // immediately on connect instead of waiting behind WMI/Defender collection.
        let mut metrics_interval = time::interval_at(
            time::Instant::now() + Duration::from_secs(2),
            Duration::from_secs(self.config.collection_interval),
        );
        let mut window_geo_interval = time::interval(Duration::from_secs(5));
        let mut rpc_poll_interval = time::interval(Duration::from_millis(5));
        let mut heartbeat_interval =
            time::interval(Duration::from_secs(self.config.keep_alive_interval_secs));
        let reconnect_sleep = time::sleep(Duration::from_secs(self.backoff_secs));
        tokio::pin!(reconnect_sleep);
        let mut last_win_rects: Option<(u32, u32, bool, Vec<WindowRect>)> = None;

        if self.comm.is_connected() {
            let tx_init = out_tx.clone();
            tokio::task::spawn_blocking(move || {
                let win_snap = collect_window_geometry_snapshot(wall_time_ns());
                let _ = tx_init.blocking_send(AsyncOutbound::WindowGeometry {
                    snapshot: win_snap,
                    force: true,
                });
            });
        }

        loop {
            if shutdown_flag.load(Ordering::Relaxed) {
                info!("Shutdown requested, exiting InfiniService HyperBus loop");
                break Ok(());
            }

            // Check for quiesce sub-second timeout fail-safe
            if self.comm.quiesce.check_timeout(wall_time_ns()) {
                error!("Quiesce freeze exceeded sub-second timeout budget -> marked Failed");
            }

            // Detect vm.fork() / Hitless VMM Live-Upgrade
            if let Some(new_ep) = self.comm.check_fork_or_epoch_change() {
                info!("Session epoch synchronized to {}", new_ep);
            }

            select! {
                Some(outbound) = out_rx.recv() => {
                    if !self.comm.is_connected() {
                        continue;
                    }
                    match outbound {
                        AsyncOutbound::CommandResponse { req_id, resp } => {
                            if let Err(e) = self.comm.send_command_response(req_id, &resp) {
                                warn!("Failed to send command response (req_id={}): {}", req_id, e);
                                self.comm.disconnect();
                                self.connection_state = ConnectionState::Disconnected;
                                reconnect_sleep.as_mut().reset(time::Instant::now() + Duration::from_secs(self.backoff_secs));
                            }
                        }
                        AsyncOutbound::RawFrames(frames) => {
                            for f in frames {
                                if let Err(e) = self.comm.send_frame(&f) {
                                    warn!("Failed to send exec frame: {}", e);
                                    self.comm.disconnect();
                                    self.connection_state = ConnectionState::Disconnected;
                                    reconnect_sleep.as_mut().reset(time::Instant::now() + Duration::from_secs(self.backoff_secs));
                                    break;
                                }
                            }
                        }
                        AsyncOutbound::ScriptCompletion { req_id, completion } => {
                            if let Err(e) = self.comm.send_script_completion(req_id, &completion) {
                                warn!("Failed to send script completion (req_id={}): {}", req_id, e);
                                self.comm.disconnect();
                                self.connection_state = ConnectionState::Disconnected;
                                reconnect_sleep.as_mut().reset(time::Instant::now() + Duration::from_secs(self.backoff_secs));
                            }
                        }
                        AsyncOutbound::Error { req_id, channel_id, opcode, msg } => {
                            let _ = self.comm.send_error(req_id, channel_id, opcode, &msg);
                        }
                        AsyncOutbound::Telemetry(sys_info) => {
                            if let Err(e) = self.comm.publish_system_telemetry(&sys_info, true) {
                                warn!("Failed to publish HyperBus telemetry: {}", e);
                                self.comm.disconnect();
                                self.connection_state = ConnectionState::Disconnected;
                                reconnect_sleep.as_mut().reset(time::Instant::now() + Duration::from_secs(self.backoff_secs));
                            }
                        }
                        AsyncOutbound::WindowGeometry { snapshot, force } => {
                            let sig = (
                                snapshot.screen_width,
                                snapshot.screen_height,
                                snapshot.reliable,
                                snapshot.rects.clone(),
                            );
                            if force || last_win_rects.as_ref() != Some(&sig) {
                                if let Err(e) = self.comm.publish_window_geometry(&snapshot) {
                                    warn!("Failed to publish HyperBus window geometry: {}", e);
                                } else {
                                    last_win_rects = Some(sig);
                                }
                            }
                        }
                    }
                }

                _ = metrics_interval.tick(), if self.comm.is_connected() => {
                    // Non-blocking coalesced trigger to dedicated telemetry thread
                    let _ = telemetry_req_tx.try_send(());
                }

                _ = window_geo_interval.tick(), if self.comm.is_connected() => {
                    let tx_geo = out_tx.clone();
                    tokio::task::spawn_blocking(move || {
                        let win_snap = collect_window_geometry_snapshot(wall_time_ns());
                        let _ = tx_geo.blocking_send(AsyncOutbound::WindowGeometry {
                            snapshot: win_snap,
                            force: false,
                        });
                    });
                }

                _ = rpc_poll_interval.tick(), if self.comm.is_connected() => {
                    // Drain all queued inbound frames without waiting for the next tick
                    for _ in 0..32 {
                        match self.comm.recv_frame() {
                            Ok(Some(frame)) => {
                                let res = self.dispatch_frame_concurrent(frame, &out_tx, &telemetry_req_tx).await;
                                self.comm.replenish_credits(1);
                                if let Err(e) = res {
                                    if self.debug_mode {
                                        debug!("HyperBus RPC dispatch error: {}", e);
                                    }
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                warn!("HyperBus RPC recv error ({}); marking disconnected", e);
                                self.comm.disconnect();
                                self.connection_state = ConnectionState::Disconnected;
                                reconnect_sleep.as_mut().reset(time::Instant::now() + Duration::from_secs(self.backoff_secs));
                                break;
                            }
                        }
                    }
                }

                _ = heartbeat_interval.tick(), if self.comm.is_connected() => {
                    if let Err(e) = self.comm.send_heartbeat() {
                        warn!("HyperBus heartbeat failed ({}); marking disconnected", e);
                        self.comm.disconnect();
                        self.connection_state = ConnectionState::Disconnected;
                        reconnect_sleep.as_mut().reset(time::Instant::now() + Duration::from_secs(self.backoff_secs));
                    }
                }

                _ = &mut reconnect_sleep, if !self.comm.is_connected() => {
                    match self.comm.connect() {
                        Ok(mode) => {
                            info!("HyperBus reconnected in mode: {}", mode);
                            self.connection_state = ConnectionState::Connected(mode);
                            self.backoff_secs = self.config.min_backoff_secs;
                            last_win_rects = None;
                            let _ = self.comm.send_handshake();
                            let tx_geo = out_tx.clone();
                            tokio::task::spawn_blocking(move || {
                                let win_snap = collect_window_geometry_snapshot(wall_time_ns());
                                let _ = tx_geo.blocking_send(AsyncOutbound::WindowGeometry {
                                    snapshot: win_snap,
                                    force: true,
                                });
                            });
                        }
                        Err(e) => {
                            self.backoff_secs = (self.backoff_secs * 2).min(self.config.max_backoff_secs);
                            self.connection_state = ConnectionState::Retrying(self.backoff_secs);
                            reconnect_sleep.as_mut().reset(time::Instant::now() + Duration::from_secs(self.backoff_secs));
                            warn!("HyperBus reconnect failed ({}), retrying in {}s", e, self.backoff_secs);
                        }
                    }
                }
            }
        }
    }

    /// Non-blocking concurrent dispatcher used by `run()`.
    /// Spawns `HBUS_CHAN_SYS_EXEC` commands/scripts on independent Tokio tasks and triggers
    /// `INTRO_OP_TELEMETRY_REQ` on the dedicated telemetry thread so slow WMI / health-check
    /// commands NEVER head-of-line-block interactive console commands or heartbeats.
    async fn dispatch_frame_concurrent(
        &mut self,
        frame: HBusRpcFrame,
        out_tx: &mpsc::Sender<AsyncOutbound>,
        telemetry_req_tx: &std::sync::mpsc::SyncSender<()>,
    ) -> Result<()> {
        let req_id = frame.header.req_id;
        let chan = frame.header.channel_id;
        let op = frame.header.opcode;
        let caps = self.comm.granted_caps();

        let req_cap = required_capability_for_channel(chan, op);
        if !hbus_capability_allowed(caps, req_cap) {
            let msg = format!(
                "capability denied for channel {} opcode {} (granted=0x{:x}, required=0x{:x})",
                chan, op, caps, req_cap
            );
            let _ = self.comm.send_error(req_id, chan, op, &msg);
            return Err(anyhow!(msg));
        }

        if chan == HBUS_CHAN_SYS_EXEC {
            // Fail-closed HMAC + freshness + replay authentication for all SYS_EXEC frames.
            let verified_payload = match self.verify_sys_exec_payload(req_id, op, &frame.payload) {
                Ok(inner) => inner,
                Err(e) => return Err(e),
            };

            let executor = Arc::clone(&self.command_executor);
            let tx = out_tx.clone();
            let epoch = self.comm.session_epoch();
            match op {
                EXEC_OP_SAFE_CMD => match serde_json::from_str::<IncomingMessage>(&verified_payload) {
                    Ok(IncomingMessage::UnsafeCommand(cmd)) => {
                        tokio::spawn(async move {
                            match executor.execute_unsafe(cmd).await {
                                Ok(resp) => {
                                    let _ = tx
                                        .send(AsyncOutbound::CommandResponse { req_id, resp })
                                        .await;
                                }
                                Err(e) => {
                                    let _ = tx
                                        .send(AsyncOutbound::Error {
                                            req_id,
                                            channel_id: HBUS_CHAN_SYS_EXEC,
                                            opcode: op,
                                            msg: format!("command execution error: {}", e),
                                        })
                                        .await;
                                }
                            }
                        });
                    }
                    Ok(msg) => {
                        // SafeCommand handlers may perform synchronous COM/WMI or system scans
                        // (`!Send` on Windows), so isolate them on Tokio's blocking pool.
                        tokio::task::spawn_blocking(move || {
                            let rt = match tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()
                            {
                                Ok(rt) => rt,
                                Err(e) => {
                                    let _ = tx.blocking_send(AsyncOutbound::Error {
                                        req_id,
                                        channel_id: HBUS_CHAN_SYS_EXEC,
                                        opcode: op,
                                        msg: format!("worker runtime error: {}", e),
                                    });
                                    return;
                                }
                            };
                            match rt.block_on(executor.execute(msg)) {
                                Ok(resp) => {
                                    let _ = tx.blocking_send(AsyncOutbound::CommandResponse {
                                        req_id,
                                        resp,
                                    });
                                }
                                Err(e) => {
                                    let _ = tx.blocking_send(AsyncOutbound::Error {
                                        req_id,
                                        channel_id: HBUS_CHAN_SYS_EXEC,
                                        opcode: op,
                                        msg: format!("command execution error: {}", e),
                                    });
                                }
                            }
                        });
                    }
                    Err(e) => {
                        let _ = self.comm.send_error(
                            req_id,
                            HBUS_CHAN_SYS_EXEC,
                            op,
                            &format!("invalid command payload: {}", e),
                        );
                    }
                },
                EXEC_OP_RUN => {
                    tokio::spawn(async move {
                        match serde_json::from_str::<ExecRequest>(&verified_payload) {
                            Ok(req) => {
                                let started = Instant::now();
                                match execute_direct_exec(&req).await {
                                    Ok((stdout, stderr, exit_code)) => {
                                        let mut frames = Vec::with_capacity(3);
                                        if !stdout.is_empty() {
                                            let chunk = ExecChunk {
                                                exec_id: req.exec_id,
                                                stream_id: 1,
                                                seq: 0,
                                                data: stdout,
                                                eof: true,
                                            };
                                            frames.push(HBusRpcFrame::new(
                                                HBUS_CHAN_SYS_EXEC,
                                                EXEC_OP_CHUNK,
                                                req_id,
                                                epoch,
                                                chunk.encode_binary(),
                                                HBUS_FLAG_RESPONSE | HBUS_FLAG_STREAM_EOF,
                                            ));
                                        }
                                        if !stderr.is_empty() {
                                            let chunk = ExecChunk {
                                                exec_id: req.exec_id,
                                                stream_id: 2,
                                                seq: 1,
                                                data: stderr,
                                                eof: true,
                                            };
                                            frames.push(HBusRpcFrame::new(
                                                HBUS_CHAN_SYS_EXEC,
                                                EXEC_OP_CHUNK,
                                                req_id,
                                                epoch,
                                                chunk.encode_binary(),
                                                HBUS_FLAG_RESPONSE | HBUS_FLAG_STREAM_EOF,
                                            ));
                                        }
                                        let exit = ExecExit {
                                            exec_id: req.exec_id,
                                            exit_code,
                                            elapsed_us: started.elapsed().as_micros() as u64,
                                        };
                                        frames.push(HBusRpcFrame::new(
                                            HBUS_CHAN_SYS_EXEC,
                                            EXEC_OP_EXIT,
                                            req_id,
                                            epoch,
                                            exit.encode_binary().to_vec(),
                                            HBUS_FLAG_RESPONSE | HBUS_FLAG_STREAM_EOF,
                                        ));
                                        let _ = tx.send(AsyncOutbound::RawFrames(frames)).await;
                                    }
                                    Err(e) => {
                                        let _ = tx
                                            .send(AsyncOutbound::Error {
                                                req_id,
                                                channel_id: HBUS_CHAN_SYS_EXEC,
                                                opcode: op,
                                                msg: format!("exec error: {}", e),
                                            })
                                            .await;
                                    }
                                }
                            }
                            Err(e) => {
                                let _ = tx
                                    .send(AsyncOutbound::Error {
                                        req_id,
                                        channel_id: HBUS_CHAN_SYS_EXEC,
                                        opcode: op,
                                        msg: format!("invalid exec request: {}", e),
                                    })
                                    .await;
                            }
                        }
                    });
                }
                EXEC_OP_PENDING_SCRIPTS => {
                    tokio::spawn(async move {
                        match serde_json::from_str::<PendingScriptsResponse>(&verified_payload) {
                            Ok(pending) => {
                                for script in &pending.scripts {
                                    let req = UnsafeCommandRequest {
                                        id: script.execution_id.clone(),
                                        raw_command: script.script_content.clone(),
                                        shell: Some(script.shell.clone()),
                                        timeout: Some(script.timeout_seconds),
                                        working_dir: None,
                                        env_vars: None,
                                        run_as: script.run_as.clone(),
                                    };
                                    let completion = match executor.execute_unsafe(req).await {
                                        Ok(r) => ScriptCompletionMessage {
                                            execution_id: script.execution_id.clone(),
                                            exit_code: r.exit_code.unwrap_or(-1),
                                            stdout: r.stdout,
                                            stderr: r.stderr,
                                            log_file: None,
                                        },
                                        Err(e) => ScriptCompletionMessage {
                                            execution_id: script.execution_id.clone(),
                                            exit_code: -1,
                                            stdout: String::new(),
                                            stderr: format!("Execution error: {}", e),
                                            log_file: None,
                                        },
                                    };
                                    let _ = tx
                                        .send(AsyncOutbound::ScriptCompletion {
                                            req_id,
                                            completion,
                                        })
                                        .await;
                                }
                            }
                            Err(e) => {
                                let _ = tx
                                    .send(AsyncOutbound::Error {
                                        req_id,
                                        channel_id: HBUS_CHAN_SYS_EXEC,
                                        opcode: op,
                                        msg: format!("invalid pending scripts payload: {}", e),
                                    })
                                    .await;
                            }
                        }
                    });
                }
                _ => {
                    let _ = self.comm.send_error(
                        req_id,
                        HBUS_CHAN_SYS_EXEC,
                        op,
                        &format!("unsupported SYS_EXEC opcode {}", op),
                    );
                }
            }
            return Ok(());
        }

        if chan == HBUS_CHAN_INTROSPECTION && op == INTRO_OP_TELEMETRY_REQ {
            let _ = telemetry_req_tx.try_send(());
            return Ok(());
        }

        // Fast control / introspection / clipboard / secret / port-hint frames run inline (<1ms)
        self.dispatch_frame(frame).await
    }

    /// Verify an inbound `HBUS_CHAN_SYS_EXEC` payload via fail-closed HMAC-SHA256 +
    /// freshness + replay checks, emitting an error frame on rejection.
    fn verify_sys_exec_payload(&mut self, req_id: u64, op: u16, payload: &[u8]) -> Result<String> {
        let raw = match std::str::from_utf8(payload) {
            Ok(s) => s,
            Err(_) => {
                let msg = "authentication failed: payload is not valid UTF-8".to_string();
                warn!(
                    "Rejecting SYS_EXEC frame (req_id={}, op={}): {}",
                    req_id, op, msg
                );
                let _ = self.comm.send_error(req_id, HBUS_CHAN_SYS_EXEC, op, &msg);
                return Err(anyhow!(msg));
            }
        };
        match crate::auth::verify_and_extract(raw) {
            Ok(inner) => Ok(inner),
            Err(e) => {
                let msg = format!("authentication failed: {}", e);
                warn!(
                    "Rejecting SYS_EXEC frame (req_id={}, op={}): {}",
                    req_id, op, msg
                );
                let _ = self.comm.send_error(req_id, HBUS_CHAN_SYS_EXEC, op, &msg);
                Err(anyhow!(msg))
            }
        }
    }

    /// Poll a single inbound HyperBus binary RPC frame and dispatch it to the owning channel handler.
    pub async fn poll_and_dispatch_once(&mut self) -> Result<bool> {
        let frame = match self.comm.recv_frame()? {
            Some(f) => f,
            None => return Ok(false),
        };
        let res = self.dispatch_frame(frame).await;
        self.comm.replenish_credits(1);
        res?;
        Ok(true)
    }

    /// Dispatch a validated `HBusRpcFrame` across Channels 0..7.
    pub async fn dispatch_frame(&mut self, frame: HBusRpcFrame) -> Result<()> {
        let req_id = frame.header.req_id;
        let chan = frame.header.channel_id;
        let op = frame.header.opcode;
        let caps = self.comm.granted_caps();

        // Defense-in-depth capability gate (deny-by-default)
        let req_cap = required_capability_for_channel(chan, op);
        if !hbus_capability_allowed(caps, req_cap) {
            let msg = format!(
                "capability denied for channel {} opcode {} (granted=0x{:x}, required=0x{:x})",
                chan, op, caps, req_cap
            );
            let _ = self.comm.send_error(req_id, chan, op, &msg);
            return Err(anyhow!(msg));
        }

        match chan {
            HBUS_CHAN_CONTROL => self.handle_control(req_id, op, &frame.payload),
            HBUS_CHAN_SYS_EXEC => self.handle_sys_exec(req_id, op, &frame.payload).await,
            HBUS_CHAN_INTROSPECTION => self.handle_introspection(req_id, op, &frame.payload).await,
            HBUS_CHAN_PORT_HINT => self.handle_port_hint(req_id, op, &frame.payload),
            HBUS_CHAN_CLIPBOARD => self.handle_clipboard(req_id, op, &frame.payload),
            HBUS_CHAN_SECRET_BROKER => self.handle_secret_broker(req_id, op, &frame.payload),
            HBUS_CHAN_CAP_MOUNT | HBUS_CHAN_COMPUTER_USE => {
                let epoch = self.comm.session_epoch();
                let ack = HBusRpcFrame::new(chan, op, req_id, epoch, Vec::new(), HBUS_FLAG_RESPONSE);
                self.comm.send_frame(&ack)?;
                Ok(())
            }
            _ => {
                let msg = format!("unknown HyperBus channel {}", chan);
                let _ = self.comm.send_error(req_id, chan, op, &msg);
                Err(anyhow!(msg))
            }
        }
    }

    fn handle_control(&mut self, req_id: u64, op: u16, payload: &[u8]) -> Result<()> {
        match op {
            CTRL_OP_HEARTBEAT => {
                let epoch = self.comm.session_epoch();
                let resp = HBusRpcFrame::new(
                    HBUS_CHAN_CONTROL,
                    CTRL_OP_HEARTBEAT,
                    req_id,
                    epoch,
                    payload.to_vec(),
                    HBUS_FLAG_RESPONSE,
                );
                self.comm.send_frame(&resp)?;
                Ok(())
            }
            CTRL_OP_EPOCH_SYNC | CTRL_OP_VMGENID_FORK => {
                let sync: EpochSyncPayload = serde_json::from_slice(payload)?;
                if let Some(ref mut t) = self.comm.transport_mut() {
                    t.sync_or_bump_epoch(Some(sync.new_session_epoch));
                }
                self.comm.secret_client.bump_session_epoch(sync.new_session_epoch);
                let epoch = self.comm.session_epoch();
                let resp = HBusRpcFrame::new(
                    HBUS_CHAN_CONTROL,
                    op,
                    req_id,
                    epoch,
                    Vec::new(),
                    HBUS_FLAG_RESPONSE,
                );
                self.comm.send_frame(&resp)?;
                Ok(())
            }
            CTRL_OP_CAP_UPDATE => {
                let upd: CapUpdatePayload = serde_json::from_slice(payload)?;
                // Never allow the remote peer to grant itself capabilities exceeding
                // the local guest-configured maximum capability mask.
                let max_caps = self.config.hbus_granted_caps;
                let clamped = upd.granted_caps & max_caps;
                if clamped != upd.granted_caps {
                    warn!(
                        "Clamped CTRL_OP_CAP_UPDATE requested=0x{:x} to local max=0x{:x} -> effective=0x{:x}",
                        upd.granted_caps, max_caps, clamped
                    );
                }
                if let Some(ref mut t) = self.comm.transport_mut() {
                    t.set_granted_caps(clamped);
                }
                let epoch = self.comm.session_epoch();
                let resp = HBusRpcFrame::new(
                    HBUS_CHAN_CONTROL,
                    CTRL_OP_CAP_UPDATE,
                    req_id,
                    epoch,
                    Vec::new(),
                    HBUS_FLAG_RESPONSE,
                );
                self.comm.send_frame(&resp)?;
                Ok(())
            }
            CTRL_OP_SHUTDOWN => {
                info!("Received HyperBus CTRL_OP_SHUTDOWN");
                self.request_shutdown();
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn handle_sys_exec(&mut self, req_id: u64, op: u16, payload: &[u8]) -> Result<()> {
        let verified_payload = self.verify_sys_exec_payload(req_id, op, payload)?;
        match op {
            EXEC_OP_RUN => {
                let req: ExecRequest = serde_json::from_str(&verified_payload)?;
                let started = Instant::now();
                let (stdout, stderr, exit_code) = execute_direct_exec(&req).await?;
                let epoch = self.comm.session_epoch();

                // Emit stdout binary chunk
                if !stdout.is_empty() {
                    let chunk = ExecChunk {
                        exec_id: req.exec_id,
                        stream_id: 1,
                        seq: 0,
                        data: stdout,
                        eof: true,
                    };
                    let f = HBusRpcFrame::new(
                        HBUS_CHAN_SYS_EXEC,
                        EXEC_OP_CHUNK,
                        req_id,
                        epoch,
                        chunk.encode_binary(),
                        HBUS_FLAG_RESPONSE | HBUS_FLAG_STREAM_EOF,
                    );
                    self.comm.send_frame(&f)?;
                }

                // Emit stderr binary chunk if non-empty
                if !stderr.is_empty() {
                    let chunk = ExecChunk {
                        exec_id: req.exec_id,
                        stream_id: 2,
                        seq: 1,
                        data: stderr,
                        eof: true,
                    };
                    let f = HBusRpcFrame::new(
                        HBUS_CHAN_SYS_EXEC,
                        EXEC_OP_CHUNK,
                        req_id,
                        epoch,
                        chunk.encode_binary(),
                        HBUS_FLAG_RESPONSE | HBUS_FLAG_STREAM_EOF,
                    );
                    self.comm.send_frame(&f)?;
                }

                // Emit binary ExecExit
                let exit = ExecExit {
                    exec_id: req.exec_id,
                    exit_code,
                    elapsed_us: started.elapsed().as_micros() as u64,
                };
                let exit_frame = HBusRpcFrame::new(
                    HBUS_CHAN_SYS_EXEC,
                    EXEC_OP_EXIT,
                    req_id,
                    epoch,
                    exit.encode_binary().to_vec(),
                    HBUS_FLAG_RESPONSE | HBUS_FLAG_STREAM_EOF,
                );
                self.comm.send_frame(&exit_frame)?;
                Ok(())
            }
            EXEC_OP_SAFE_CMD => {
                let msg: IncomingMessage = serde_json::from_str(&verified_payload)?;
                let resp = self.command_executor.execute(msg).await?;
                self.comm.send_command_response(req_id, &resp)?;
                Ok(())
            }
            EXEC_OP_PENDING_SCRIPTS => {
                let pending: PendingScriptsResponse = serde_json::from_str(&verified_payload)?;
                for script in &pending.scripts {
                    let req = UnsafeCommandRequest {
                        id: script.execution_id.clone(),
                        raw_command: script.script_content.clone(),
                        shell: Some(script.shell.clone()),
                        timeout: Some(script.timeout_seconds),
                        working_dir: None,
                        env_vars: None,
                        run_as: script.run_as.clone(),
                    };
                    let completion = match self
                        .command_executor
                        .execute(IncomingMessage::UnsafeCommand(req))
                        .await
                    {
                        Ok(r) => ScriptCompletionMessage {
                            execution_id: script.execution_id.clone(),
                            exit_code: r.exit_code.unwrap_or(-1),
                            stdout: r.stdout,
                            stderr: r.stderr,
                            log_file: None,
                        },
                        Err(e) => ScriptCompletionMessage {
                            execution_id: script.execution_id.clone(),
                            exit_code: -1,
                            stdout: String::new(),
                            stderr: format!("Execution error: {}", e),
                            log_file: None,
                        },
                    };
                    self.comm.send_script_completion(req_id, &completion)?;
                }
                Ok(())
            }
            _ => {
                let msg = format!("unsupported SYS_EXEC opcode {}", op);
                let _ = self.comm.send_error(req_id, HBUS_CHAN_SYS_EXEC, op, &msg);
                Err(anyhow!(msg))
            }
        }
    }

    async fn handle_introspection(&mut self, req_id: u64, op: u16, payload: &[u8]) -> Result<()> {
        let now_ns = wall_time_ns();
        let epoch = self.comm.session_epoch();
        match op {
            INTRO_OP_TELEMETRY_REQ => {
                let info = self.collector.collect().await?;
                self.comm.publish_system_telemetry(&info, true)?;
                Ok(())
            }
            INTRO_OP_PSI_SNAPSHOT => {
                let psi = collect_psi_snapshot(now_ns);
                let wire = serde_json::to_vec(&psi)?;
                let resp = HBusRpcFrame::new(
                    HBUS_CHAN_INTROSPECTION,
                    INTRO_OP_PSI_SNAPSHOT,
                    req_id,
                    epoch,
                    wire,
                    HBUS_FLAG_RESPONSE,
                );
                self.comm.send_frame(&resp)?;
                Ok(())
            }
            INTRO_OP_QUIESCE_FREEZE => {
                let q: QuiesceFreezePayload = serde_json::from_slice(payload)?;
                let freeze_id = q.freeze_id.unwrap_or(req_id);
                let caps = self.comm.granted_caps();
                self.comm
                    .quiesce
                    .request_freeze(freeze_id, q.timeout_ms, now_ns, caps)?;
                #[cfg(target_os = "linux")]
                {
                    for mp in &q.mount_paths {
                        match QuiesceHandshake::execute_os_freeze(mp) {
                            Ok(()) => self.comm.quiesce.record_frozen_mount(mp.clone()),
                            Err(e) => {
                                warn!("Quiesce FIFREEZE({}) failed ({}); thawing already-frozen mounts", mp, e);
                                let _ = self.comm.quiesce.abort_freeze();
                                let msg = format!("quiesce freeze failed on {}: {}", mp, e);
                                let _ = self.comm.send_error(req_id, HBUS_CHAN_INTROSPECTION, op, &msg);
                                return Err(anyhow!(msg));
                            }
                        }
                    }
                }
                let dur_us = self.comm.quiesce.ack_frozen(freeze_id, wall_time_ns())?;
                let ack = QuiesceAckPayload {
                    freeze_id,
                    state_code: self.comm.quiesce.state_code(),
                    freeze_duration_us: dur_us,
                };
                let resp = HBusRpcFrame::new(
                    HBUS_CHAN_INTROSPECTION,
                    INTRO_OP_QUIESCE_FREEZE,
                    req_id,
                    epoch,
                    serde_json::to_vec(&ack)?,
                    HBUS_FLAG_RESPONSE,
                );
                self.comm.send_frame(&resp)?;
                Ok(())
            }
            INTRO_OP_QUIESCE_THAW => {
                let freeze_id = if payload.is_empty() {
                    req_id
                } else {
                    let t: QuiesceThawPayload = serde_json::from_slice(payload)?;
                    t.freeze_id.unwrap_or(req_id)
                };
                self.comm.quiesce.request_thaw(freeze_id)?;
                let thaw_errs = self.comm.quiesce.thaw_all_frozen_mounts();
                self.comm.quiesce.ack_thawed(freeze_id)?;
                if !thaw_errs.is_empty() {
                    warn!("Quiesce thaw completed with {} mount error(s)", thaw_errs.len());
                }
                let ack = QuiesceAckPayload {
                    freeze_id,
                    state_code: self.comm.quiesce.state_code(),
                    freeze_duration_us: self.comm.quiesce.freeze_duration_us,
                };
                let resp = HBusRpcFrame::new(
                    HBUS_CHAN_INTROSPECTION,
                    INTRO_OP_QUIESCE_THAW,
                    req_id,
                    epoch,
                    serde_json::to_vec(&ack)?,
                    HBUS_FLAG_RESPONSE,
                );
                self.comm.send_frame(&resp)?;
                Ok(())
            }
            INTRO_OP_WINDOW_GEOMETRY => {
                // Support both host-initiated geometry snapshot requests (empty payload,
                // `{"request":true}`, `{"type":"window_geometry_request"}`, or a signed
                // envelope wrapping one) and single-window upsert frames for backward compatibility.
                let is_snapshot_request = payload.is_empty()
                    || serde_json::from_slice::<serde_json::Value>(payload)
                        .ok()
                        .map(|v| {
                            if v.get("request").and_then(|r| r.as_bool()) == Some(true)
                                || v.get("type").and_then(|t| t.as_str())
                                    == Some("window_geometry_request")
                            {
                                return true;
                            }
                            if v.get("type").and_then(|t| t.as_str()) == Some("signed") {
                                if let Some(inner_str) = v.get("payload").and_then(|p| p.as_str()) {
                                    if let Ok(inner) =
                                        serde_json::from_str::<serde_json::Value>(inner_str)
                                    {
                                        return inner.get("request").and_then(|r| r.as_bool())
                                            == Some(true)
                                            || inner.get("type").and_then(|t| t.as_str())
                                                == Some("window_geometry_request");
                                    }
                                }
                            }
                            false
                        })
                        .unwrap_or(false);

                if is_snapshot_request {
                    let snap = collect_window_geometry_snapshot(now_ns);
                    let wire = serde_json::to_vec(&snap)?;
                    let resp = HBusRpcFrame::new(
                        HBUS_CHAN_INTROSPECTION,
                        INTRO_OP_WINDOW_GEOMETRY,
                        req_id,
                        epoch,
                        wire,
                        HBUS_FLAG_RESPONSE,
                    );
                    self.comm.send_frame(&resp)?;
                    Ok(())
                } else {
                    let win: WindowGeometry = serde_json::from_slice(payload)?;
                    self.comm.windows.upsert(win);
                    let resp = HBusRpcFrame::new(
                        HBUS_CHAN_INTROSPECTION,
                        INTRO_OP_WINDOW_GEOMETRY,
                        req_id,
                        epoch,
                        (self.comm.windows.count() as u32).to_le_bytes().to_vec(),
                        HBUS_FLAG_RESPONSE,
                    );
                    self.comm.send_frame(&resp)?;
                    Ok(())
                }
            }
            _ => {
                let msg = format!("unsupported INTROSPECTION opcode {}", op);
                let _ = self
                    .comm
                    .send_error(req_id, HBUS_CHAN_INTROSPECTION, op, &msg);
                Err(anyhow!(msg))
            }
        }
    }

    fn handle_port_hint(&mut self, req_id: u64, op: u16, payload: &[u8]) -> Result<()> {
        let epoch = self.comm.session_epoch();
        let caps = self.comm.granted_caps();
        match op {
            PORT_HINT_OP_REGISTER => {
                let p: PortHintRegisterPayload = serde_json::from_slice(payload)?;
                match self
                    .comm
                    .port_hints
                    .register_hint(&p.bind_addr, p.port, p.uid, &p.label, caps)
                {
                    Ok(()) => {
                        let resp = HBusRpcFrame::new(
                            HBUS_CHAN_PORT_HINT,
                            PORT_HINT_OP_REGISTER,
                            req_id,
                            epoch,
                            Vec::new(),
                            HBUS_FLAG_RESPONSE,
                        );
                        self.comm.send_frame(&resp)?;
                        Ok(())
                    }
                    Err(e) => {
                        let _ = self
                            .comm
                            .send_error(req_id, HBUS_CHAN_PORT_HINT, op, &e.to_string());
                        Err(e)
                    }
                }
            }
            PORT_HINT_OP_LIST => {
                let wire = serde_json::to_vec(self.comm.port_hints.entries())?;
                let resp = HBusRpcFrame::new(
                    HBUS_CHAN_PORT_HINT,
                    PORT_HINT_OP_LIST,
                    req_id,
                    epoch,
                    wire,
                    HBUS_FLAG_RESPONSE,
                );
                self.comm.send_frame(&resp)?;
                Ok(())
            }
            _ => Err(anyhow!("unsupported PORT_HINT opcode {}", op)),
        }
    }

    fn handle_clipboard(&mut self, req_id: u64, op: u16, payload: &[u8]) -> Result<()> {
        let epoch = self.comm.session_epoch();
        match op {
            CLIP_OP_OFFER => {
                // Verify SlabDescriptor wire format (40 B) and read zero-copy payload if SHM active
                let desc = SlabDescriptor::decode(payload)?;
                let data_len = if let Some(t) = self.comm.transport_mut() {
                    if t.is_pcie_shm() {
                        t.read_slab_shared(&desc)?.len() as u64
                    } else {
                        desc.length
                    }
                } else {
                    desc.length
                };
                let resp = HBusRpcFrame::new(
                    HBUS_CHAN_CLIPBOARD,
                    CLIP_OP_OFFER,
                    req_id,
                    epoch,
                    data_len.to_le_bytes().to_vec(),
                    HBUS_FLAG_RESPONSE | HBUS_FLAG_SLAB_REF,
                );
                self.comm.send_frame(&resp)?;
                Ok(())
            }
            _ => Err(anyhow!("unsupported CLIPBOARD opcode {}", op)),
        }
    }

    fn handle_secret_broker(&mut self, req_id: u64, op: u16, payload: &[u8]) -> Result<()> {
        let epoch = self.comm.session_epoch();
        if op == SECRET_OP_REVOKE_TOKEN {
            self.comm.secret_client.revoke_and_zeroize_all();
        } else if !payload.is_empty() {
            // Store ephemeral token payload in memory-locked volatile-zeroized buffer
            self.comm
                .secret_client
                .store_ephemeral_secret(req_id, payload.to_vec());
        }
        let resp = HBusRpcFrame::new(
            HBUS_CHAN_SECRET_BROKER,
            op,
            req_id,
            epoch,
            Vec::new(),
            HBUS_FLAG_RESPONSE,
        );
        self.comm.send_frame(&resp)?;
        Ok(())
    }
}

/// Execute `EXEC_OP_RUN` directly via `tokio::process::Command::new(&req.command).args(&req.args)`
/// without shell string joining, preventing shell metacharacter interpretation/injection.
async fn execute_direct_exec(req: &ExecRequest) -> Result<(Vec<u8>, Vec<u8>, i32)> {
    use std::process::Stdio;

    if req.command.is_empty() {
        return Err(anyhow!("exec command must be non-empty"));
    }

    let mut cmd = tokio::process::Command::new(&req.command);
    cmd.args(&req.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_remove("INFINISERVICE_SHARED_SECRET");

    if !req.cwd.is_empty() {
        cmd.current_dir(&req.cwd);
    }

    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    let child = cmd
        .spawn()
        .map_err(|e| anyhow!("failed to spawn '{}': {}", req.command, e))?;
    let pid = child.id().unwrap_or(0);
    let timeout = Duration::from_millis((req.timeout_ms as u64).max(1));

    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(output)) => Ok((
            output.stdout,
            output.stderr,
            output.status.code().unwrap_or(-1),
        )),
        Ok(Err(e)) => Err(anyhow!("failed waiting for '{}': {}", req.command, e)),
        Err(_) => {
            // `child` is dropped when the timeout future drops (`kill_on_drop(true)`),
            // and on Unix we also signal the entire process group to avoid orphaned children.
            if pid > 0 {
                #[cfg(unix)]
                unsafe {
                    libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                }
                #[cfg(windows)]
                {
                    let _ = std::process::Command::new("taskkill")
                        .args(["/PID", &pid.to_string(), "/T", "/F"])
                        .output();
                }
            }
            Err(anyhow!(
                "direct exec '{}' timed out after {:?}",
                req.command,
                timeout
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_exec_passes_shell_metacharacters_literally() {
        let req = ExecRequest {
            exec_id: 99,
            command: "/bin/echo".to_string(),
            args: vec![
                "safe; echo INJECTED | cat $(id)".to_string(),
                "$HOME".to_string(),
            ],
            cwd: String::new(),
            timeout_ms: 5000,
        };
        let (stdout, stderr, exit_code) = execute_direct_exec(&req).await.unwrap();
        assert_eq!(exit_code, 0);
        assert!(stderr.is_empty());
        let out = String::from_utf8(stdout).unwrap();
        assert_eq!(out.trim(), "safe; echo INJECTED | cat $(id) $HOME");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_exec_handles_empty_command_stderr_exit_code_and_timeout() {
        let empty = ExecRequest {
            exec_id: 1,
            command: String::new(),
            args: vec![],
            cwd: String::new(),
            timeout_ms: 1000,
        };
        assert!(execute_direct_exec(&empty).await.is_err());

        let err_cmd = ExecRequest {
            exec_id: 2,
            command: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo out; echo err >&2; exit 42".to_string()],
            cwd: "/tmp".to_string(),
            timeout_ms: 2000,
        };
        let (stdout, stderr, code) = execute_direct_exec(&err_cmd).await.unwrap();
        assert_eq!(String::from_utf8(stdout).unwrap().trim(), "out");
        assert_eq!(String::from_utf8(stderr).unwrap().trim(), "err");
        assert_eq!(code, 42);

        let slow = ExecRequest {
            exec_id: 3,
            command: "/bin/sleep".to_string(),
            args: vec!["5".to_string()],
            cwd: String::new(),
            timeout_ms: 50,
        };
        let err = execute_direct_exec(&slow).await.unwrap_err();
        assert!(err.to_string().contains("timed out"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn service_dispatch_control_introspection_clipboard_secret_and_port_hint() {
        use std::os::unix::net::UnixStream;

        let all_caps = HBUS_CAP_CONTROL
            | HBUS_CAP_INTROSPECT
            | HBUS_CAP_QUIESCE
            | HBUS_CAP_SYS_EXEC
            | HBUS_CAP_CLIPBOARD
            | HBUS_CAP_SECRET_TOKEN
            | HBUS_CAP_NET_PORT_HINT
            | HBUS_CAP_MOUNT_RO
            | HBUS_CAP_COMPUTER_USE;

        let mut cfg = Config::default();
        cfg.hbus_granted_caps = all_caps;
        cfg.port_hint_enabled = true;
        cfg.port_hint_min_port = 3000;
        cfg.port_hint_max_port = 9000;
        cfg.port_hint_allowed_uid = 1000;

        let (host_sock, guest_sock) = UnixStream::pair().unwrap();
        host_sock.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        guest_sock.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let mut host = BinaryStream::Unix(host_sock);
        let mut host_credits = 1000u64;

        let mut svc = InfiniService::new(cfg, true);
        assert_eq!(*svc.connection_state(), ConnectionState::Disconnected);

        let transport = HyperBusTransport::from_binary_stream(
            BinaryStream::Unix(guest_sock),
            1,
            all_caps,
            128,
            "unit_test",
        );
        svc.communicator_mut().attach_transport(transport);
        svc.initialize().await.unwrap();
        assert_eq!(
            *svc.connection_state(),
            ConnectionState::Connected(TransportMode::VsockFallback)
        );

        // Drain initial CTRL_OP_HELLO from initialize()
        let hello = host.read_frame_validated(1, all_caps, &mut host_credits, 1).unwrap().unwrap();
        assert_eq!(hello.header.channel_id, HBUS_CHAN_CONTROL);
        assert_eq!(hello.header.opcode, CTRL_OP_HELLO);

        // 1. CONTROL heartbeat echo
        let hb = HBusRpcFrame::new(HBUS_CHAN_CONTROL, CTRL_OP_HEARTBEAT, 10, 1, b"hb-1".to_vec(), 0);
        svc.dispatch_frame(hb).await.unwrap();
        let resp = host.read_frame_validated(1, all_caps, &mut host_credits, 1).unwrap().unwrap();
        assert_eq!(resp.payload, b"hb-1");

        // 2. CONTROL cap update clamps escalation attempts to local max
        let cap_upd = HBusRpcFrame::new(
            HBUS_CHAN_CONTROL,
            CTRL_OP_CAP_UPDATE,
            11,
            1,
            serde_json::to_vec(&serde_json::json!({ "granted_caps": u64::MAX })).unwrap(),
            0,
        );
        svc.dispatch_frame(cap_upd).await.unwrap();
        let _ = host.read_frame_validated(1, all_caps, &mut host_credits, 1).unwrap().unwrap();
        assert_eq!(svc.communicator_mut().granted_caps(), all_caps);

        // 3. INTROSPECTION PSI snapshot + Window Geometry upsert + snapshot request
        let psi_req = HBusRpcFrame::new(HBUS_CHAN_INTROSPECTION, INTRO_OP_PSI_SNAPSHOT, 12, 1, vec![], 0);
        svc.dispatch_frame(psi_req).await.unwrap();
        let psi_resp = host.read_frame_validated(1, all_caps, &mut host_credits, 1).unwrap().unwrap();
        let _parsed_psi: PsiSnapshot = serde_json::from_slice(&psi_resp.payload).unwrap();

        let wg_upsert = WindowGeometry {
            window_id: 7,
            pid: 42,
            title: "Term".to_string(),
            app_id: "term".to_string(),
            x: 0,
            y: 0,
            width: 800,
            height: 600,
            z_order: 1,
            focused: true,
            visible: true,
        };
        let wg_frame = HBusRpcFrame::new(
            HBUS_CHAN_INTROSPECTION,
            INTRO_OP_WINDOW_GEOMETRY,
            13,
            1,
            serde_json::to_vec(&wg_upsert).unwrap(),
            0,
        );
        svc.dispatch_frame(wg_frame).await.unwrap();
        let wg_resp = host.read_frame_validated(1, all_caps, &mut host_credits, 1).unwrap().unwrap();
        assert_eq!(u32::from_le_bytes(wg_resp.payload.try_into().unwrap()), 1);

        // 4. PORT_HINT register + list
        let ph_reg = HBusRpcFrame::new(
            HBUS_CHAN_PORT_HINT,
            PORT_HINT_OP_REGISTER,
            14,
            1,
            serde_json::to_vec(&serde_json::json!({
                "bind_addr": "127.0.0.1",
                "port": 8080,
                "uid": 1000,
                "label": "web"
            }))
            .unwrap(),
            0,
        );
        svc.dispatch_frame(ph_reg).await.unwrap();
        let _ = host.read_frame_validated(1, all_caps, &mut host_credits, 1).unwrap().unwrap();

        let ph_list = HBusRpcFrame::new(HBUS_CHAN_PORT_HINT, PORT_HINT_OP_LIST, 15, 1, vec![], 0);
        svc.dispatch_frame(ph_list).await.unwrap();
        let ph_resp = host.read_frame_validated(1, all_caps, &mut host_credits, 1).unwrap().unwrap();
        let entries: Vec<PortHintEntry> = serde_json::from_slice(&ph_resp.payload).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].port, 8080);

        // 5. CLIPBOARD offer
        let desc = SlabDescriptor {
            slab_id: 0,
            generation: 1,
            offset: 0,
            length: 123,
            flags: 1,
            session_epoch: 1,
            crc32c: 0,
        };
        let clip = HBusRpcFrame::new(HBUS_CHAN_CLIPBOARD, CLIP_OP_OFFER, 16, 1, desc.encode().to_vec(), 0);
        svc.dispatch_frame(clip).await.unwrap();
        let clip_resp = host.read_frame_validated(1, all_caps, &mut host_credits, 1).unwrap().unwrap();
        assert_eq!(u64::from_le_bytes(clip_resp.payload.try_into().unwrap()), 123);

        // 6. SECRET_BROKER store + revoke
        let sb_store = HBusRpcFrame::new(HBUS_CHAN_SECRET_BROKER, SECRET_OP_ISSUE_OIDC, 17, 1, b"tok".to_vec(), 0);
        svc.dispatch_frame(sb_store).await.unwrap();
        let _ = host.read_frame_validated(1, all_caps, &mut host_credits, 1).unwrap().unwrap();
        let sb_rev = HBusRpcFrame::new(HBUS_CHAN_SECRET_BROKER, SECRET_OP_REVOKE_TOKEN, 18, 1, vec![], 0);
        svc.dispatch_frame(sb_rev).await.unwrap();
        let _ = host.read_frame_validated(1, all_caps, &mut host_credits, 1).unwrap().unwrap();

        // 7. CAP_MOUNT & COMPUTER_USE acks
        let mnt = HBusRpcFrame::new(HBUS_CHAN_CAP_MOUNT, MOUNT_OP_ISSUE, 19, 1, vec![], 0);
        svc.dispatch_frame(mnt).await.unwrap();
        let _ = host.read_frame_validated(1, all_caps, &mut host_credits, 1).unwrap().unwrap();

        let cu = HBusRpcFrame::new(HBUS_CHAN_COMPUTER_USE, CU_OP_REGISTER_FRAME, 20, 1, vec![], 0);
        svc.dispatch_frame(cu).await.unwrap();
        let _ = host.read_frame_validated(1, all_caps, &mut host_credits, 1).unwrap().unwrap();

        // 8. SYS_EXEC fails closed on invalid UTF-8 / unauthenticated payload
        let bad_utf8 = HBusRpcFrame::new(HBUS_CHAN_SYS_EXEC, EXEC_OP_SAFE_CMD, 21, 1, vec![0xFF, 0xFE], 0);
        assert!(svc.dispatch_frame(bad_utf8).await.is_err());
        let err_f = host.read_frame_validated(1, all_caps, &mut host_credits, 1).unwrap().unwrap();
        assert_ne!(err_f.header.flags & HBUS_FLAG_ERROR, 0);

        // 9. CONTROL epoch sync bumps session epoch
        let ep_sync = HBusRpcFrame::new(
            HBUS_CHAN_CONTROL,
            CTRL_OP_EPOCH_SYNC,
            22,
            1,
            serde_json::to_vec(&serde_json::json!({ "new_session_epoch": 5 })).unwrap(),
            0,
        );
        svc.dispatch_frame(ep_sync).await.unwrap();
        assert_eq!(svc.communicator_mut().session_epoch(), 5);
        let ep_resp = host.read_frame_validated(5, all_caps, &mut host_credits, 1).unwrap().unwrap();
        assert_eq!(ep_resp.header.session_epoch, 5);

        // 10. CONTROL shutdown sets shutdown flag
        let shut = HBusRpcFrame::new(HBUS_CHAN_CONTROL, CTRL_OP_SHUTDOWN, 23, 5, vec![], 0);
        svc.dispatch_frame(shut).await.unwrap();
        assert!(svc.shutdown_handle().load(Ordering::SeqCst));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn service_dispatch_denies_ungranted_capability() {
        use std::os::unix::net::UnixStream;

        let mut cfg = Config::default();
        cfg.hbus_granted_caps = HBUS_CAP_CONTROL;
        let (host_sock, guest_sock) = UnixStream::pair().unwrap();
        host_sock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let mut host = BinaryStream::Unix(host_sock);

        let mut svc = InfiniService::new(cfg, false);
        svc.communicator_mut().attach_transport(HyperBusTransport::from_binary_stream(
            BinaryStream::Unix(guest_sock),
            1,
            HBUS_CAP_CONTROL,
            16,
            "cap_test",
        ));

        let unauth = HBusRpcFrame::new(HBUS_CHAN_CLIPBOARD, CLIP_OP_OFFER, 99, 1, vec![], 0);
        assert!(svc.dispatch_frame(unauth).await.is_err());
        let mut credits = 10;
        let err_f = host
            .read_frame_validated(1, HBUS_CAP_CONTROL | HBUS_CAP_CLIPBOARD, &mut credits, 1)
            .unwrap()
            .unwrap();
        assert_ne!(err_f.header.flags & HBUS_FLAG_ERROR, 0);
    }

    #[tokio::test]
    async fn reconnect_backoff_not_starved_when_greater_than_collection_interval() {
        // Regression test for RC-06: previously `metrics_interval.tick()` lacked
        // `if self.comm.is_connected()`, and `time::sleep(backoff)` was re-created on
        // every `select!` iteration. Once `backoff_secs > collection_interval` (32s > 30s),
        // `metrics_interval` cancelled `time::sleep(backoff)` forever so `connect()` never ran.
        let mut cfg = Config::default();
        cfg.collection_interval = 1; // 1s metrics tick
        cfg.min_backoff_secs = 2;    // 2s backoff > collection_interval
        cfg.max_backoff_secs = 4;
        cfg.hbus_shm_path = Some(std::path::PathBuf::from("/nonexistent/infinibay/test-shm-starvation"));
        cfg.hbus_vsock_port = 65500; // unserved port so connect() fails cleanly

        let mut svc = InfiniService::new(cfg, false);
        let shutdown = svc.shutdown_handle();

        // Let the loop run for 3.2s: if metrics_interval (1s) starved reconnect_sleep (2s),
        // connection_state would stay Disconnected forever instead of transitioning to Retrying(4).
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(3200)).await;
            shutdown.store(true, Ordering::SeqCst);
        });

        let _ = svc.run().await;
        assert!(
            matches!(svc.connection_state(), ConnectionState::Retrying(_)),
            "expected reconnect arm to fire despite backoff > collection_interval, got {:?}",
            svc.connection_state()
        );
    }
}
