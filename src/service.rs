//! InfiniService main loop & HyperBus v1.0 channel dispatcher
//!
//! Dispatches all 8 HyperBus channels (`CONTROL`, `SECRET_BROKER`, `CAP_MOUNT`, `CLIPBOARD`,
//! `COMPUTER_USE`, `SYS_EXEC`, `PORT_HINT`, `INTROSPECTION`), publishes live telemetry to
//! Plane 1 (4 KiB seqlock TelemetryPage), and handles `vm.fork()` / Hitless VMM Live-Upgrade
//! epoch bumps without hanging.

use crate::collector::DataCollector;
use crate::commands::executor::CommandExecutor;
use crate::commands::{
    IncomingMessage, PendingScriptsResponse, ScriptCompletionMessage, UnsafeCommandRequest,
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
use tokio::time;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Connected(TransportMode),
    Disconnected,
    Retrying(u64),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuiesceFreezePayload {
    timeout_ms: u64,
    #[serde(default)]
    mount_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuiesceAckPayload {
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
    command_executor: CommandExecutor,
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
        let command_executor = CommandExecutor::new().expect("CommandExecutor should initialize");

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

    /// Main event loop:
    /// - Publishes Plane 1 seqlock TelemetryPage (fast path, 0 VM-exits in SHM mode)
    /// - Polls Plane 2 binary RPC frames (or `AF_VSOCK` fallback stream)
    /// - Detects `vm.fork()` / Hitless VMM Live-Upgrade via `session_epoch` & ACPI VMGENID
    /// - Handles quiesce timeout fail-safe and heartbeats
    pub async fn run(&mut self) -> Result<()> {
        info!(
            "Starting InfiniService HyperBus loop (metrics={}s, telemetry_page={}ms, vsock_port={})",
            self.config.collection_interval,
            self.config.telemetry_page_interval_ms,
            self.config.hbus_vsock_port
        );

        let shutdown_flag = self.shutdown_requested.clone();
        let mut metrics_interval = time::interval(Duration::from_secs(self.config.collection_interval));
        let mut rpc_poll_interval = time::interval(Duration::from_millis(25));
        let mut heartbeat_interval =
            time::interval(Duration::from_secs(self.config.keep_alive_interval_secs));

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
                _ = metrics_interval.tick() => {
                    if self.comm.is_connected() {
                        match self.collector.collect().await {
                            Ok(sys_info) => {
                                if let Err(e) = self.comm.publish_system_telemetry(&sys_info, true) {
                                    warn!("Failed to publish HyperBus telemetry: {}", e);
                                    self.comm.disconnect();
                                    self.connection_state = ConnectionState::Disconnected;
                                }
                            }
                            Err(e) => error!("Telemetry collection error: {}", e),
                        }
                    }
                }

                _ = rpc_poll_interval.tick(), if self.comm.is_connected() => {
                    match self.poll_and_dispatch_once().await {
                        Ok(true) => debug!("Dispatched HyperBus RPC frame"),
                        Ok(false) => {}
                        Err(e) => {
                            if self.debug_mode {
                                debug!("HyperBus RPC poll error: {}", e);
                            }
                        }
                    }
                }

                _ = heartbeat_interval.tick(), if self.comm.is_connected() => {
                    if let Err(e) = self.comm.send_heartbeat() {
                        warn!("HyperBus heartbeat failed ({}); marking disconnected", e);
                        self.comm.disconnect();
                        self.connection_state = ConnectionState::Disconnected;
                    }
                }

                _ = time::sleep(Duration::from_secs(self.backoff_secs)), if !self.comm.is_connected() => {
                    match self.comm.connect() {
                        Ok(mode) => {
                            info!("HyperBus reconnected in mode: {}", mode);
                            self.connection_state = ConnectionState::Connected(mode);
                            self.backoff_secs = self.config.min_backoff_secs;
                            let _ = self.comm.send_handshake();
                        }
                        Err(e) => {
                            self.backoff_secs = (self.backoff_secs * 2).min(self.config.max_backoff_secs);
                            self.connection_state = ConnectionState::Retrying(self.backoff_secs);
                            debug!("HyperBus reconnect failed ({}), retrying in {}s", e, self.backoff_secs);
                        }
                    }
                }
            }
        }
    }

    /// Poll a single inbound HyperBus binary RPC frame and dispatch it to the owning channel handler.
    pub async fn poll_and_dispatch_once(&mut self) -> Result<bool> {
        let frame = match self.comm.recv_frame()? {
            Some(f) => f,
            None => return Ok(false),
        };
        self.dispatch_frame(frame).await?;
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
                if let Some(ref mut t) = self.comm.transport_mut() {
                    t.set_granted_caps(upd.granted_caps);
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
        match op {
            EXEC_OP_RUN => {
                let req: ExecRequest = serde_json::from_slice(payload)?;
                let started = Instant::now();
                let raw_cmd = if req.args.is_empty() {
                    req.command.clone()
                } else {
                    format!("{} {}", req.command, req.args.join(" "))
                };
                let unsafe_req = UnsafeCommandRequest {
                    id: format!("exec-{}", req.exec_id),
                    raw_command: raw_cmd,
                    shell: if cfg!(windows) {
                        Some("powershell".to_string())
                    } else {
                        Some("sh".to_string())
                    },
                    timeout: Some((req.timeout_ms / 1000).max(1)),
                    working_dir: if req.cwd.is_empty() { None } else { Some(req.cwd.clone()) },
                    env_vars: None,
                    run_as: None,
                };
                let cmd_resp = self
                    .command_executor
                    .execute(IncomingMessage::UnsafeCommand(unsafe_req))
                    .await?;
                let epoch = self.comm.session_epoch();

                // Emit stdout binary chunk
                if !cmd_resp.stdout.is_empty() {
                    let chunk = ExecChunk {
                        exec_id: req.exec_id,
                        stream_id: 1,
                        seq: 0,
                        data: cmd_resp.stdout.into_bytes(),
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
                if !cmd_resp.stderr.is_empty() {
                    let chunk = ExecChunk {
                        exec_id: req.exec_id,
                        stream_id: 2,
                        seq: 1,
                        data: cmd_resp.stderr.into_bytes(),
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
                    exit_code: cmd_resp.exit_code.unwrap_or(if cmd_resp.success { 0 } else { -1 }),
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
                let msg: IncomingMessage = serde_json::from_slice(payload)?;
                let resp = self.command_executor.execute(msg).await?;
                self.comm.send_command_response(req_id, &resp)?;
                Ok(())
            }
            EXEC_OP_PENDING_SCRIPTS => {
                let pending: PendingScriptsResponse = serde_json::from_slice(payload)?;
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
                let caps = self.comm.granted_caps();
                self.comm
                    .quiesce
                    .request_freeze(req_id, q.timeout_ms, now_ns, caps)?;
                #[cfg(target_os = "linux")]
                {
                    for mp in &q.mount_paths {
                        let _ = QuiesceHandshake::execute_os_freeze(mp);
                    }
                }
                let dur_us = self.comm.quiesce.ack_frozen(req_id, wall_time_ns())?;
                let ack = QuiesceAckPayload {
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
                self.comm.quiesce.request_thaw(req_id)?;
                self.comm.quiesce.ack_thawed(req_id)?;
                let ack = QuiesceAckPayload {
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
