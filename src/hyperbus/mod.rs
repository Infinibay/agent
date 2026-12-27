//! Hyperion Native Host-Guest Fabric: **HyperBus (`HBus` v1.0)**
//!
//! Replaces legacy `virtio-serial` (`org.infinibay.agent`, Red Hat `vioserial`/`virtio_console`,
//! QGA, JSON/base64 polling) with Hyperion's 3-plane binary fabric:
//!
//! - **Mode 1 (PCIe BAR2 SHM `0x4859:0x0300`):**
//!   - Plane 1: 4 KiB Telemetry Page (seqlock with Release/Acquire fences, 0 VM-exits)
//!   - Plane 2: SPSC Lock-Free RPC Rings (fixed 32 B `HBusRpcHeader`, single-fetch anti-TOCTOU)
//!   - Plane 3: Bulk Zero-Copy Slab Arena (CRC32C + generation counter)
//! - **Mode 2 (Automatic `AF_VSOCK` port `4859` fallback):**
//!   - Same 32 B binary framing over `AF_VSOCK` when PCIe `0x4859:0x0300` is unavailable.

pub mod abi;
pub mod channels;
pub mod shm;
pub mod transport;
pub mod window_geometry;

pub use abi::*;
pub use channels::*;
pub use shm::*;
pub use transport::*;
pub use window_geometry::*;
