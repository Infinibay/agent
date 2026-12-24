//! Configuration management for InfiniService (HyperBus v1.0)

use crate::hyperbus::{
    HBUS_CAP_CONTROL, HBUS_CAP_INTROSPECT, HBUS_CAP_QUIESCE, HBUS_CAP_SYS_EXEC,
    HBUS_DEFAULT_VSOCK_PORT, HBUS_HOST_VSOCK_CID, HBusMemfdLayout, HyperBusTransportConfig,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Interval between full metrics collection cycles (in seconds)
    pub collection_interval: u64,

    /// Fast Plane 1 seqlock TelemetryPage publish interval (in milliseconds)
    pub telemetry_page_interval_ms: u64,

    /// Optional explicit HyperBus SHM device/file path (overrides PCIe 0x4859:0x0300 auto-detection)
    pub hbus_shm_path: Option<PathBuf>,

    /// Target host CID for automatic `AF_VSOCK` fallback (default: 2 = VMADDR_CID_HOST)
    pub hbus_vsock_cid: u32,

    /// Target port for automatic `AF_VSOCK` fallback (default: 4859 = HBUS_DEFAULT_VSOCK_PORT)
    pub hbus_vsock_port: u32,

    /// Initial HyperBus session epoch (must be >= 1)
    pub hbus_initial_session_epoch: u64,

    /// Initial granted capability bitmask (deny-by-default; explicit opt-in per channel)
    pub hbus_granted_caps: u64,

    /// Initial RPC flow-control credits
    pub hbus_initial_credits: u64,

    /// Whether a live HyperBus transport (PCIe SHM or AF_VSOCK) is required at startup
    pub require_transport: bool,

    /// Opt-in flag for Channel 6 (`PORT_HINT`). Strictly disabled by default.
    pub port_hint_enabled: bool,

    /// Allowlisted loopback port range minimum for `PORT_HINT`
    pub port_hint_min_port: u16,

    /// Allowlisted loopback port range maximum for `PORT_HINT`
    pub port_hint_max_port: u16,

    /// Allowlisted UID for `PORT_HINT`
    pub port_hint_allowed_uid: u32,

    /// Log level
    pub log_level: String,

    /// Service name/identifier
    pub service_name: String,

    /// Minimum backoff interval in seconds for HyperBus reconnect attempts
    pub min_backoff_secs: u64,

    /// Maximum backoff interval in seconds for HyperBus reconnect attempts
    pub max_backoff_secs: u64,

    /// Read timeout in milliseconds for non-blocking RPC polls
    pub read_timeout_ms: u64,

    /// Heartbeat interval in seconds
    pub keep_alive_interval_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            collection_interval: 30,
            telemetry_page_interval_ms: 1000,
            hbus_shm_path: None,
            hbus_vsock_cid: HBUS_HOST_VSOCK_CID,
            hbus_vsock_port: HBUS_DEFAULT_VSOCK_PORT,
            hbus_initial_session_epoch: 1,
            hbus_granted_caps: HBUS_CAP_CONTROL
                | HBUS_CAP_INTROSPECT
                | HBUS_CAP_SYS_EXEC
                | HBUS_CAP_QUIESCE,
            hbus_initial_credits: 256,
            require_transport: false,
            port_hint_enabled: false,
            port_hint_min_port: 3000,
            port_hint_max_port: 9999,
            port_hint_allowed_uid: 1000,
            log_level: "info".to_string(),
            service_name: "infiniservice".to_string(),
            min_backoff_secs: 2,
            max_backoff_secs: 60,
            read_timeout_ms: 200,
            keep_alive_interval_secs: 30,
        }
    }
}

impl Config {
    pub fn load() -> Result<Self> {
        let mut config = Self::default();
        config.validate_and_fix();
        Ok(config)
    }

    pub fn validate_and_fix(&mut self) {
        if self.collection_interval == 0 {
            self.collection_interval = 30;
        }
        if self.telemetry_page_interval_ms < 50 {
            self.telemetry_page_interval_ms = 50;
        }
        if self.hbus_initial_session_epoch == 0 {
            self.hbus_initial_session_epoch = 1;
        }
        if self.hbus_vsock_port == 0 {
            self.hbus_vsock_port = HBUS_DEFAULT_VSOCK_PORT;
        }
        if self.hbus_initial_credits == 0 {
            self.hbus_initial_credits = 64;
        }
        if self.min_backoff_secs == 0 {
            self.min_backoff_secs = 1;
        }
        if self.max_backoff_secs < self.min_backoff_secs {
            self.max_backoff_secs = self.min_backoff_secs;
        }
        if self.read_timeout_ms < 20 {
            self.read_timeout_ms = 20;
        }
        if self.read_timeout_ms > 5000 {
            self.read_timeout_ms = 5000;
        }
        if self.keep_alive_interval_secs < 5 {
            self.keep_alive_interval_secs = 5;
        }
        if self.port_hint_min_port > self.port_hint_max_port {
            std::mem::swap(&mut self.port_hint_min_port, &mut self.port_hint_max_port);
        }
    }

    pub fn to_transport_config(&self) -> HyperBusTransportConfig {
        HyperBusTransportConfig {
            shm_path_override: self.hbus_shm_path.clone(),
            vsock_cid: self.hbus_vsock_cid,
            vsock_port: self.hbus_vsock_port,
            initial_session_epoch: self.hbus_initial_session_epoch,
            granted_caps: self.hbus_granted_caps,
            initial_credits: self.hbus_initial_credits,
            read_timeout_ms: self.read_timeout_ms,
            layout: HBusMemfdLayout::default_with_epoch(self.hbus_initial_session_epoch),
        }
    }

    pub fn apply_development_mode(&mut self) {
        self.min_backoff_secs = 1;
        self.max_backoff_secs = 10;
        self.read_timeout_ms = 100;
        self.keep_alive_interval_secs = 15;
    }
}
