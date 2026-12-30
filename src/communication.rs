//! HyperBus v1.0 Communication Layer for InfiniService
//!
//! Replaces legacy `virtio-serial` (`org.infinibay.agent` / Red Hat `vioserial` / QGA)
//! with Hyperion's native 3-plane HyperBus fabric + automatic binary `AF_VSOCK` (port 4859) fallback.

use crate::collector::SystemInfo;
use crate::commands::{CommandResponse, ScriptCompletionMessage};
use crate::hyperbus::*;
use anyhow::{anyhow, Result};
use log::{debug, info, warn};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Handshake payload sent on `HBUS_CHAN_CONTROL / CTRL_OP_HELLO`.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HandshakeMessage {
    pub vm_id: String,
    pub version: String,
    pub platform: String,
    pub transport_mode: String,
    pub session_epoch: u64,
    pub granted_caps: u64,
    pub protocol_version: u16,
}

impl HandshakeMessage {
    pub fn new(
        vm_id: String,
        platform: String,
        transport_mode: TransportMode,
        session_epoch: u64,
        granted_caps: u64,
    ) -> Self {
        Self {
            vm_id,
            version: env!("CARGO_PKG_VERSION").to_string(),
            platform,
            transport_mode: transport_mode.to_string(),
            session_epoch,
            granted_caps,
            protocol_version: HBUS_VERSION,
        }
    }
}

/// Error payload sent on `HBUS_CHAN_CONTROL` with `HBUS_FLAG_ERROR`.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ErrorMessage {
    pub timestamp_ns: u64,
    pub context: String,
    pub error: String,
}

impl ErrorMessage {
    pub fn new(error: String, context: String) -> Self {
        Self {
            timestamp_ns: wall_time_ns(),
            context,
            error,
        }
    }
}

/// Keep-alive payload sent on `HBUS_CHAN_CONTROL / CTRL_OP_HEARTBEAT`.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct KeepAliveMessage {
    pub sequence_number: u64,
    pub session_epoch: u64,
    pub uptime_ns: u64,
}

fn wall_time_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// High-level HyperBus communicator managing transport connection, Plane 1 telemetry,
/// Plane 2 binary RPC framing, Plane 3 slab transfers, and `vm.fork()` / live-upgrade epoch sync.
pub struct HyperBusCommunicator {
    vm_id: String,
    transport_cfg: HyperBusTransportConfig,
    transport: Option<HyperBusTransport>,
    started_at: Instant,
    heartbeat_seq: u64,
    last_vmgenid: Option<[u8; 16]>,
    vmgenid_changes: u64,
    pub quiesce: QuiesceHandshake,
    pub windows: WindowGeometryTable,
    pub port_hints: PortHintRegistry,
    pub secret_client: SecretBrokerClient,
    pub clipboard: ClipboardSlabChannel,
    pub local_slab_arena: SlabArena,
}

impl HyperBusCommunicator {
    pub fn new(
        vm_id: String,
        transport_cfg: HyperBusTransportConfig,
        port_hints: PortHintRegistry,
    ) -> Self {
        let epoch = transport_cfg.initial_session_epoch.max(1);
        let local_slab_arena = SlabArena::create(
            transport_cfg.layout.slab_count,
            transport_cfg.layout.slab_size,
            epoch,
        )
        .expect("default local SlabArena geometry is valid");

        Self {
            vm_id,
            transport_cfg,
            transport: None,
            started_at: Instant::now(),
            heartbeat_seq: 0,
            last_vmgenid: read_acpi_vmgenid(),
            vmgenid_changes: 0,
            quiesce: QuiesceHandshake::new(),
            windows: WindowGeometryTable::new(),
            port_hints,
            secret_client: SecretBrokerClient::new(epoch),
            clipboard: ClipboardSlabChannel::new(),
            local_slab_arena,
        }
    }

    /// Attach an already-constructed `HyperBusTransport` (used by tests and custom wiring).
    pub fn attach_transport(&mut self, transport: HyperBusTransport) {
        let ep = transport.session_epoch();
        self.secret_client.bump_session_epoch(ep);
        self.transport = Some(transport);
    }

    pub fn vm_id(&self) -> &str {
        &self.vm_id
    }

    pub fn is_connected(&self) -> bool {
        self.transport.is_some()
    }

    pub fn transport_mode(&self) -> Option<TransportMode> {
        self.transport.as_ref().map(|t| t.mode())
    }

    pub fn session_epoch(&self) -> u64 {
        self.transport
            .as_ref()
            .map(|t| t.session_epoch())
            .unwrap_or(self.transport_cfg.initial_session_epoch)
    }

    pub fn granted_caps(&self) -> u64 {
        self.transport
            .as_ref()
            .map(|t| t.granted_caps())
            .unwrap_or(self.transport_cfg.granted_caps)
    }

    pub fn transport_mut(&mut self) -> Option<&mut HyperBusTransport> {
        self.transport.as_mut()
    }

    /// Auto-detect Mode 1 (PCIe 0x4859:0x0300 SHM) or fall back to Mode 2 (`AF_VSOCK` 4859).
    pub fn connect(&mut self) -> Result<TransportMode> {
        let transport = HyperBusTransport::connect_auto(&self.transport_cfg)?;
        let mode = transport.mode();
        self.transport = Some(transport);
        Ok(mode)
    }

    pub fn disconnect(&mut self) {
        self.transport = None;
    }

    /// Check for `vm.fork()` / Hitless VMM Live-Upgrade via ACPI VMGENID or shared `session_epoch`.
    /// Resets rings/credits and zeroizes ephemeral secrets cleanly without hanging.
    pub fn check_fork_or_epoch_change(&mut self) -> Option<u64> {
        let mut bumped_epoch = None;

        // 1. Check ACPI VMGENID change
        let current_vgid = read_acpi_vmgenid();
        if current_vgid.is_some() && current_vgid != self.last_vmgenid {
            self.last_vmgenid = current_vgid;
            self.vmgenid_changes += 1;
            let next_ep = self.session_epoch().saturating_add(1);
            warn!(
                "ACPI VMGENID change detected (count={}): vm.fork() / restore — bumping session_epoch to {} and zeroizing ephemeral secrets",
                self.vmgenid_changes, next_ep
            );
            if let Some(ref mut t) = self.transport {
                t.sync_or_bump_epoch(Some(next_ep));
            }
            self.secret_client.bump_session_epoch(next_ep);
            bumped_epoch = Some(next_ep);
        }

        // 2. Check host-driven session_epoch bump in shared SHM page
        if let Some(ref mut t) = self.transport {
            if let Some(new_ep) = t.sync_or_bump_epoch(None) {
                info!(
                    "Host session_epoch bump detected -> {} (Hitless VMM Live-Upgrade / fork)",
                    new_ep
                );
                self.secret_client.bump_session_epoch(new_ep);
                bumped_epoch = Some(new_ep);
            }
        }

        bumped_epoch
    }

    /// Send binary `CTRL_OP_HELLO` handshake on `HBUS_CHAN_CONTROL`.
    pub fn send_handshake(&mut self) -> Result<u64> {
        let (mode, epoch, caps, req_id) = {
            let t = self
                .transport
                .as_mut()
                .ok_or_else(|| anyhow!("HyperBus not connected"))?;
            (t.mode(), t.session_epoch(), t.granted_caps(), t.next_req_id())
        };
        let hello = HandshakeMessage::new(
            self.vm_id.clone(),
            std::env::consts::OS.to_string(),
            mode,
            epoch,
            caps,
        );
        let payload = serde_json::to_vec(&hello)?;
        let frame = HBusRpcFrame::new(
            HBUS_CHAN_CONTROL,
            CTRL_OP_HELLO,
            req_id,
            epoch,
            payload,
            HBUS_FLAG_NONE,
        );
        self.send_frame(&frame)
    }

    /// Send binary heartbeat on `HBUS_CHAN_CONTROL / CTRL_OP_HEARTBEAT`.
    pub fn send_heartbeat(&mut self) -> Result<u64> {
        self.heartbeat_seq += 1;
        let epoch = self.session_epoch();
        let req_id = self
            .transport
            .as_ref()
            .ok_or_else(|| anyhow!("HyperBus not connected"))?
            .next_req_id();
        let hb = KeepAliveMessage {
            sequence_number: self.heartbeat_seq,
            session_epoch: epoch,
            uptime_ns: self.started_at.elapsed().as_nanos() as u64,
        };
        let payload = serde_json::to_vec(&hb)?;
        let frame = HBusRpcFrame::new(
            HBUS_CHAN_CONTROL,
            CTRL_OP_HEARTBEAT,
            req_id,
            epoch,
            payload,
            HBUS_FLAG_NONE,
        );
        self.send_frame(&frame)
    }

    /// Publish live telemetry into Plane 1 (4 KiB seqlock TelemetryPage — 0 VM-exits in SHM mode)
    /// and optionally emit a full `INTRO_OP_TELEMETRY_FULL` frame on `HBUS_CHAN_INTROSPECTION`.
    pub fn publish_system_telemetry(
        &mut self,
        info: &SystemInfo,
        send_full_rpc: bool,
    ) -> Result<u64> {
        let now_ns = wall_time_ns();
        let psi = collect_psi_snapshot(now_ns);
        let epoch = self.session_epoch();
        let is_fb = self
            .transport
            .as_ref()
            .map(|t| t.is_vsock_fallback())
            .unwrap_or(true);

        let snap = TelemetrySnapshot {
            seq: 0,
            session_epoch: epoch,
            host_monotonic_ns: now_ns,
            guest_uptime_ns: info.metrics.system.uptime_seconds.saturating_mul(1_000_000_000),
            cpu_pressure_avg10_ppm: psi.cpu.some_avg10_ppm,
            mem_pressure_avg10_ppm: psi.memory.some_avg10_ppm,
            io_pressure_avg10_ppm: psi.io.some_avg10_ppm,
            active_windows: self.windows.count() as u32,
            vcpu_steal_ns: 0,
            guest_free_mem_kb: info.metrics.memory.available_kb,
            quiesce_state: self.quiesce.state_code(),
            vsock_fallback_active: is_fb,
        };

        let (disk_total_mb, disk_free_mb) = info.metrics.disk.usage_stats.iter().fold(
            (0u64, 0u64),
            |(tot, avail), d| {
                (
                    tot.saturating_add((d.total_gb * 1024.0) as u64),
                    avail.saturating_add((d.available_gb * 1024.0) as u64),
                )
            },
        );
        let primary_ipv4_be = info
            .metrics
            .network
            .interfaces
            .iter()
            .filter(|i| i.is_up)
            .flat_map(|i| i.ip_addresses.iter())
            .find_map(|s| s.parse::<Ipv4Addr>().ok().filter(|ip| !ip.is_loopback()))
            .map(u32::from)
            .unwrap_or(0);
        let net_ifaces_up = info
            .metrics
            .network
            .interfaces
            .iter()
            .filter(|i| i.is_up)
            .count() as u32;

        let ext = ExtendedTelemetry {
            cpu_usage_ppm: (info.metrics.cpu.usage_percent as f64 * 10_000.0)
                .clamp(0.0, 1_000_000.0) as u32,
            active_users: 0,
            mem_total_kb: info.metrics.memory.total_kb,
            mem_used_kb: info.metrics.memory.used_kb,
            disk_total_mb,
            disk_free_mb,
            heartbeat_monotonic_ns: self.started_at.elapsed().as_nanos() as u64,
            primary_ipv4_be,
            net_ifaces_up,
            process_count: info.metrics.processes.len() as u32,
            listening_ports: info.metrics.ports.iter().filter(|p| p.is_listening).count() as u32,
            vmgenid_counter: self.vmgenid_changes,
        };

        let seq = {
            let t = self
                .transport
                .as_mut()
                .ok_or_else(|| anyhow!("HyperBus not connected"))?;
            t.publish_telemetry(&snap, Some(&ext))?
        };

        if send_full_rpc {
            let payload = serde_json::to_vec(info)?;
            if payload.len() <= HBUS_MAX_PAYLOAD_BYTES as usize {
                let req_id = self.transport.as_ref().unwrap().next_req_id();
                let frame = HBusRpcFrame::new(
                    HBUS_CHAN_INTROSPECTION,
                    INTRO_OP_TELEMETRY_FULL,
                    req_id,
                    epoch,
                    payload,
                    HBUS_FLAG_NONE,
                );
                let _ = self.send_frame(&frame);
            } else {
                debug!(
                    "Full telemetry payload ({} B) exceeds single RPC slot; Plane 1 seqlock page updated (seq={})",
                    payload.len(),
                    seq
                );
            }
        }

        Ok(seq)
    }

    /// Publish a top-level window geometry snapshot on `HBUS_CHAN_INTROSPECTION / INTRO_OP_WINDOW_GEOMETRY`
    /// so the host can apply server-side privacy blur to application windows while keeping the
    /// desktop background and taskbar crisp.
    ///
    /// Respects the active transport's maximum payload size (`64 KiB` on PCIe SHM, `4 MiB` on
    /// `VsockFallback`). If the serialized snapshot with icons exceeds the transport limit,
    /// icons are gracefully stripped so reliable window rects are still delivered.
    pub fn publish_window_geometry(&mut self, snapshot: &WindowGeometrySnapshot) -> Result<u64> {
        let epoch = self.session_epoch();
        let max_payload: usize = match self.transport_mode() {
            Some(TransportMode::PcieShm) => HBUS_MAX_PAYLOAD_BYTES as usize,
            _ => HBUS_VSOCK_MAX_PAYLOAD_BYTES as usize,
        };
        let req_id = self
            .transport
            .as_ref()
            .ok_or_else(|| anyhow!("HyperBus not connected"))?
            .next_req_id();
        let payload = serialize_bounded_window_geometry(snapshot, max_payload)?;
        let frame = HBusRpcFrame::new(
            HBUS_CHAN_INTROSPECTION,
            INTRO_OP_WINDOW_GEOMETRY,
            req_id,
            epoch,
            payload,
            HBUS_FLAG_NONE,
        );
        self.send_frame(&frame)
    }

    pub fn send_frame(&mut self, frame: &HBusRpcFrame) -> Result<u64> {
        let t = self
            .transport
            .as_mut()
            .ok_or_else(|| anyhow!("HyperBus not connected"))?;
        t.send_frame(frame)
    }

    pub fn recv_frame(&mut self) -> Result<Option<HBusRpcFrame>> {
        let t = self
            .transport
            .as_mut()
            .ok_or_else(|| anyhow!("HyperBus not connected"))?;
        t.recv_frame(1)
    }

    /// Replenish flow-control credits after an inbound frame has been consumed/dispatched.
    pub fn replenish_credits(&mut self, delta: u64) {
        if let Some(ref mut t) = self.transport {
            t.replenish_credits(delta);
        }
    }

    pub fn send_command_response(&mut self, req_id: u64, resp: &CommandResponse) -> Result<u64> {
        let epoch = self.session_epoch();
        // SHM Plane 2 slots are capped at HBUS_MAX_PAYLOAD_BYTES (64 KiB);
        // AF_VSOCK streams accept up to HBUS_VSOCK_MAX_PAYLOAD_BYTES (4 MiB, matching hyperbus_bridge & MessageRouter).
        let max_payload: usize = match self.transport_mode() {
            Some(TransportMode::PcieShm) => HBUS_MAX_PAYLOAD_BYTES as usize,
            _ => HBUS_VSOCK_MAX_PAYLOAD_BYTES as usize,
        };
        let payload = serialize_bounded_command_response(resp, max_payload)?;
        let flags = if resp.success {
            HBUS_FLAG_RESPONSE
        } else {
            HBUS_FLAG_RESPONSE | HBUS_FLAG_ERROR
        };
        let frame = HBusRpcFrame::new(
            HBUS_CHAN_SYS_EXEC,
            EXEC_OP_SAFE_CMD,
            req_id,
            epoch,
            payload,
            flags,
        );
        self.send_frame(&frame)
    }

    pub fn send_script_completion(
        &mut self,
        req_id: u64,
        completion: &ScriptCompletionMessage,
    ) -> Result<u64> {
        let epoch = self.session_epoch();
        let payload = serde_json::to_vec(completion)?;
        let frame = HBusRpcFrame::new(
            HBUS_CHAN_SYS_EXEC,
            EXEC_OP_SCRIPT_COMPLETE,
            req_id,
            epoch,
            payload,
            HBUS_FLAG_RESPONSE,
        );
        self.send_frame(&frame)
    }

    pub fn send_error(&mut self, req_id: u64, channel_id: u16, opcode: u16, msg: &str) -> Result<u64> {
        let epoch = self.session_epoch();
        let err = ErrorMessage::new(msg.to_string(), format!("chan:{}:op:{}", channel_id, opcode));
        let payload = serde_json::to_vec(&err)?;
        let frame = HBusRpcFrame::new(
            channel_id,
            opcode,
            req_id,
            epoch,
            payload,
            HBUS_FLAG_RESPONSE | HBUS_FLAG_ERROR,
        );
        self.send_frame(&frame)
    }
}

/// Serialize a `WindowGeometrySnapshot` to JSON bounded by `max_payload`.
/// If including app icons exceeds `max_payload` (e.g. on 64 KiB PCIe SHM slots),
/// gracefully strips icons while preserving `reliable` and all window rects.
pub(crate) fn serialize_bounded_window_geometry(
    snapshot: &WindowGeometrySnapshot,
    max_payload: usize,
) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(snapshot)?;
    if payload.len() <= max_payload {
        return Ok(payload);
    }

    if !snapshot.icons.is_empty() {
        warn!(
            "Window geometry payload ({} B) exceeds transport limit ({} B); stripping {} icons to preserve reliable window rects",
            payload.len(),
            max_payload,
            snapshot.icons.len()
        );
        let stripped = snapshot.without_icons();
        let stripped_payload = serde_json::to_vec(&stripped)?;
        if stripped_payload.len() <= max_payload {
            return Ok(stripped_payload);
        }
        return Err(anyhow!(
            "window geometry payload still exceeds transport limit after stripping icons ({} > {} B)",
            stripped_payload.len(),
            max_payload
        ));
    }

    Err(anyhow!(
        "window geometry payload exceeds transport limit ({} > {} B)",
        payload.len(),
        max_payload
    ))
}

/// Serialize a `CommandResponse` to JSON bounded by `max_payload`, truncating both
/// `stdout` and `stderr` (including when JSON escaping expands control/quote bytes).
pub(crate) fn serialize_bounded_command_response(
    resp: &CommandResponse,
    max_payload: usize,
) -> Result<Vec<u8>> {
    const STDOUT_NOTICE: &str = "\n... [output truncated to fit transport limit]";
    const STDERR_NOTICE: &str = "\n... [stderr truncated to fit transport limit]";

    let mut payload = serde_json::to_vec(resp)?;
    if payload.len() <= max_payload {
        return Ok(payload);
    }

    let mut bounded = resp.clone();
    // Reserve headroom for JSON metadata + truncation notices
    let budget = max_payload.saturating_sub(2048);
    let stderr_budget = (budget / 5).min(bounded.stderr.len());
    let stdout_budget = budget.saturating_sub(stderr_budget);
    if bounded.stdout.len() > stdout_budget {
        let omitted = bounded.stdout.len() - stdout_budget;
        let mut cut = stdout_budget;
        while cut > 0 && !bounded.stdout.is_char_boundary(cut) {
            cut -= 1;
        }
        bounded.stdout.truncate(cut);
        bounded.stdout.push_str(&format!(
            "\n... [output truncated: {} bytes omitted to fit transport limit]",
            omitted
        ));
    }
    if bounded.stderr.len() > stderr_budget {
        let omitted = bounded.stderr.len() - stderr_budget;
        let mut cut = stderr_budget;
        while cut > 0 && !bounded.stderr.is_char_boundary(cut) {
            cut -= 1;
        }
        bounded.stderr.truncate(cut);
        bounded.stderr.push_str(&format!(
            "\n... [stderr truncated: {} bytes omitted]",
            omitted
        ));
    }
    payload = serde_json::to_vec(&bounded)?;

    // If JSON escaping (e.g. control bytes / quotes / backslashes) still pushed it over
    // `max_payload`, iteratively halve whichever of `stdout` / `stderr` is larger until it fits.
    while payload.len() > max_payload
        && (bounded.stdout.len() > 256 || bounded.stderr.len() > 256)
    {
        if bounded.stdout.len() >= bounded.stderr.len() && bounded.stdout.len() > 256 {
            let mut cut = bounded.stdout.len() / 2;
            while cut > 0 && !bounded.stdout.is_char_boundary(cut) {
                cut -= 1;
            }
            bounded.stdout.truncate(cut);
            bounded.stdout.push_str(STDOUT_NOTICE);
        } else if bounded.stderr.len() > 256 {
            let mut cut = bounded.stderr.len() / 2;
            while cut > 0 && !bounded.stderr.is_char_boundary(cut) {
                cut -= 1;
            }
            bounded.stderr.truncate(cut);
            bounded.stderr.push_str(STDERR_NOTICE);
        } else {
            break;
        }
        payload = serde_json::to_vec(&bounded)?;
    }

    if payload.len() > max_payload && bounded.data.is_some() {
        bounded.data = None;
        payload = serde_json::to_vec(&bounded)?;
    }

    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn truncates_both_stdout_and_escaped_stderr_to_fit_max_payload() {
        // Control chars expand 6x (`\u001b`) in JSON, exercising the post-escape truncation loop
        // even when stdout is empty.
        let escaped_stderr = "\x1b".repeat(20_000);
        let resp = crate::commands::create_response(
            "cmd-stderr-big".to_string(),
            false,
            String::new(),
            escaped_stderr,
            Some(1),
            "unsafe",
            Duration::from_millis(5),
            None,
        );
        let max_payload = 8192;
        let wire = serialize_bounded_command_response(&resp, max_payload).unwrap();
        assert!(
            wire.len() <= max_payload,
            "wire len {} exceeded max_payload {}",
            wire.len(),
            max_payload
        );
        let parsed: CommandResponse = serde_json::from_slice(&wire).unwrap();
        assert!(parsed.stderr.contains("stderr truncated"));
    }

    #[test]
    fn handshake_and_error_message_helpers() {
        let hello = HandshakeMessage::new(
            "vm-42".to_string(),
            "linux".to_string(),
            TransportMode::PcieShm,
            3,
            HBUS_CAP_CONTROL,
        );
        assert_eq!(hello.vm_id, "vm-42");
        assert_eq!(hello.transport_mode, "pcie-shm");
        assert_eq!(hello.protocol_version, HBUS_VERSION);
        assert_eq!(hello.session_epoch, 3);

        let err = ErrorMessage::new("boom".to_string(), "chan:0:op:1".to_string());
        assert_eq!(err.error, "boom");
        assert_eq!(err.context, "chan:0:op:1");
        assert!(err.timestamp_ns > 0);
    }

    #[test]
    fn communicator_disconnected_errors_cleanly() {
        let mut comm = HyperBusCommunicator::new(
            "vm-1".to_string(),
            HyperBusTransportConfig::default(),
            PortHintRegistry::disabled(),
        );
        assert_eq!(comm.vm_id(), "vm-1");
        assert!(!comm.is_connected());
        assert!(comm.transport_mode().is_none());
        assert!(comm.send_handshake().is_err());
        assert!(comm.send_heartbeat().is_err());
        assert!(comm.recv_frame().is_err());
        assert!(comm.send_error(1, HBUS_CHAN_CONTROL, CTRL_OP_HELLO, "err").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn communicator_full_rpc_lifecycle_over_unix_stream() {
        use crate::collector::*;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let (host_sock, guest_sock) = UnixStream::pair().unwrap();
        host_sock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        guest_sock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();

        let mut host = BinaryStream::Unix(host_sock);
        let caps = HBUS_CAP_CONTROL | HBUS_CAP_INTROSPECT | HBUS_CAP_SYS_EXEC;
        let transport = HyperBusTransport::from_binary_stream(
            BinaryStream::Unix(guest_sock),
            2,
            caps,
            32,
            "test_stream",
        );

        let mut comm = HyperBusCommunicator::new(
            "vm-comm".to_string(),
            HyperBusTransportConfig::default(),
            PortHintRegistry::disabled(),
        );
        comm.attach_transport(transport);
        assert!(comm.is_connected());
        assert_eq!(comm.transport_mode(), Some(TransportMode::VsockFallback));
        assert_eq!(comm.session_epoch(), 2);

        let mut host_credits = 100u64;

        // Handshake
        comm.send_handshake().unwrap();
        let f = host.read_frame_validated(2, caps, &mut host_credits, 1).unwrap().unwrap();
        assert_eq!(f.header.channel_id, HBUS_CHAN_CONTROL);
        assert_eq!(f.header.opcode, CTRL_OP_HELLO);
        let hs: HandshakeMessage = serde_json::from_slice(&f.payload).unwrap();
        assert_eq!(hs.vm_id, "vm-comm");

        // Heartbeat
        comm.send_heartbeat().unwrap();
        let f = host.read_frame_validated(2, caps, &mut host_credits, 1).unwrap().unwrap();
        assert_eq!(f.header.opcode, CTRL_OP_HEARTBEAT);
        let hb: KeepAliveMessage = serde_json::from_slice(&f.payload).unwrap();
        assert_eq!(hb.sequence_number, 1);

        // Publish telemetry + full RPC
        let sys_info = SystemInfo {
            timestamp: 1234,
            metrics: SystemMetrics {
                cpu: CpuMetrics { usage_percent: 25.0, cores_usage: vec![25.0], temperature: None },
                memory: MemoryMetrics { total_kb: 4096, used_kb: 2048, available_kb: 2048, swap_total_kb: None, swap_used_kb: None },
                disk: DiskMetrics {
                    usage_stats: vec![DiskUsage { mount_point: "/".to_string(), total_gb: 10.0, used_gb: 4.0, available_gb: 6.0, filesystem: "ext4".to_string() }],
                    io_stats: DiskIO { read_bytes_per_sec: 0, write_bytes_per_sec: 0, read_ops_per_sec: 0, write_ops_per_sec: 0, io_utilization_percent: 0.0 },
                },
                network: NetworkMetrics {
                    interfaces: vec![NetworkInterface {
                        name: "eth0".to_string(),
                        bytes_received: 0,
                        bytes_sent: 0,
                        packets_received: 0,
                        packets_sent: 0,
                        errors_in: 0,
                        errors_out: 0,
                        ip_addresses: vec!["127.0.0.1".to_string(), "10.0.2.15".to_string()],
                        is_up: true,
                    }],
                },
                system: SystemInfoMetrics {
                    uptime_seconds: 60,
                    name: "Linux".to_string(),
                    os_version: "1".to_string(),
                    kernel_version: "6.0".to_string(),
                    hostname: "vm".to_string(),
                    load_average: None,
                },
                processes: vec![],
                ports: vec![PortInfo {
                    port: 22,
                    protocol: "TCP".to_string(),
                    state: "LISTEN".to_string(),
                    process_id: None,
                    process_name: None,
                    is_listening: true,
                }],
                windows_services: vec![],
            },
        };
        let seq = comm.publish_system_telemetry(&sys_info, true).unwrap();
        assert_eq!(seq, 2);
        let f = host.read_frame_validated(2, caps, &mut host_credits, 1).unwrap().unwrap();
        assert_eq!(f.header.channel_id, HBUS_CHAN_INTROSPECTION);
        assert_eq!(f.header.opcode, INTRO_OP_TELEMETRY_FULL);

        // Command response (success + error flag)
        let ok_resp = crate::commands::create_response(
            "id-1".to_string(),
            true,
            "ok".to_string(),
            String::new(),
            Some(0),
            "safe",
            Duration::from_millis(1),
            None,
        );
        comm.send_command_response(55, &ok_resp).unwrap();
        let f = host.read_frame_validated(2, caps, &mut host_credits, 1).unwrap().unwrap();
        assert_eq!(f.header.flags, HBUS_FLAG_RESPONSE);

        // Window geometry publish
        let wg = WindowGeometrySnapshot {
            screen_width: 1920,
            screen_height: 1080,
            reliable: true,
            source: "x11".to_string(),
            captured_at_ns: 100,
            rects: vec![],
            icons: std::collections::HashMap::new(),
        };
        comm.publish_window_geometry(&wg).unwrap();
        let f = host.read_frame_validated(2, caps, &mut host_credits, 1).unwrap().unwrap();
        assert_eq!(f.header.opcode, INTRO_OP_WINDOW_GEOMETRY);

        // Error frame
        comm.send_error(99, HBUS_CHAN_CONTROL, CTRL_OP_HELLO, "bad").unwrap();
        let f = host.read_frame_validated(2, caps, &mut host_credits, 1).unwrap().unwrap();
        assert_eq!(f.header.flags, HBUS_FLAG_RESPONSE | HBUS_FLAG_ERROR);

        comm.disconnect();
        assert!(!comm.is_connected());
    }

    #[test]
    fn serialize_bounded_drops_large_data_field_if_needed() {
        let resp = crate::commands::create_response(
            "cmd-big-data".to_string(),
            true,
            "short".to_string(),
            String::new(),
            Some(0),
            "safe",
            Duration::from_millis(1),
            Some(serde_json::json!({ "blob": "x".repeat(10_000) })),
        );
        let wire = serialize_bounded_command_response(&resp, 1024).unwrap();
        assert!(wire.len() <= 1024);
        let parsed: CommandResponse = serde_json::from_slice(&wire).unwrap();
        assert!(parsed.data.is_none());
    }

    #[test]
    fn window_geometry_uses_vsock_limit_and_strips_icons_on_64k_shm_limit() {
        let mut icons = std::collections::HashMap::new();
        let mut rects = Vec::with_capacity(64);
        for i in 0..16 {
            icons.insert(format!("app{}.exe", i), "B".repeat(6144));
        }
        for i in 0..64 {
            rects.push(WindowRect {
                x: (i * 12) as i32,
                y: (i * 8) as i32,
                width: 800,
                height: 600,
                kind: WindowKind::App,
                icon_id: Some(format!("app{}.exe", i % 16)),
            });
        }
        let snap = WindowGeometrySnapshot {
            screen_width: 1920,
            screen_height: 1080,
            reliable: true,
            source: "win32".to_string(),
            captured_at_ns: 999,
            rects,
            icons,
        };

        // On VsockFallback (4 MiB limit), full snapshot with all 16 icons fits intact.
        let vsock_wire =
            serialize_bounded_window_geometry(&snap, HBUS_VSOCK_MAX_PAYLOAD_BYTES as usize)
                .expect("vsock payload should fit intact");
        assert!(vsock_wire.len() > HBUS_MAX_PAYLOAD_BYTES as usize);
        let vsock_parsed: WindowGeometrySnapshot = serde_json::from_slice(&vsock_wire).unwrap();
        assert!(vsock_parsed.reliable);
        assert_eq!(vsock_parsed.rects.len(), 64);
        assert_eq!(vsock_parsed.icons.len(), 16);

        // On PCIe SHM (64 KiB limit), icons are stripped gracefully while keeping reliable rects.
        let shm_wire = serialize_bounded_window_geometry(&snap, HBUS_MAX_PAYLOAD_BYTES as usize)
            .expect("64 KiB SHM fallback should strip icons and succeed");
        assert!(shm_wire.len() <= HBUS_MAX_PAYLOAD_BYTES as usize);
        let shm_parsed: WindowGeometrySnapshot = serde_json::from_slice(&shm_wire).unwrap();
        assert!(shm_parsed.reliable);
        assert_eq!(shm_parsed.rects.len(), 64);
        assert!(shm_parsed.icons.is_empty());
        assert!(shm_parsed.rects.iter().all(|r| r.icon_id.is_none()));
    }
}
