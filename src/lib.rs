//! InfiniService — Multiplatform Guest Agent for Infinibay over Hyperion **HyperBus (`HBus` v1.0)**
//!
//! Runs inside Linux and Windows VMs to:
//! - Publish live system & PSI telemetry via Plane 1 (4 KiB seqlock TelemetryPage, 0 VM-exits)
//! - Communicate with the host over Plane 2 (SPSC lock-free binary RPC rings, 32 B header,
//!   single-fetch anti-TOCTOU) with automatic fallback to binary `AF_VSOCK` port `4859`
//! - Transfer bulk clipboard/DnD/file payloads zero-copy via Plane 3 (Slab Arena + CRC32C)
//! - Handle binary channels: `CONTROL`, `SECRET_BROKER`, `CAP_MOUNT`, `CLIPBOARD`,
//!   `COMPUTER_USE`, `SYS_EXEC`, `PORT_HINT`, and `INTROSPECTION` (PSI, sub-second quiesce, windows).

pub mod auth;
pub mod collector;
pub mod commands;
pub mod communication;
pub mod config;
pub mod hyperbus;
pub mod os_detection;
pub mod service;

pub use commands::{CommandResponse, IncomingMessage};
pub use communication::{ErrorMessage, HandshakeMessage, HyperBusCommunicator, KeepAliveMessage};
pub use config::Config;
pub use os_detection::{OsInfo, OsType};
pub use service::InfiniService;
